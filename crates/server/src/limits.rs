//! Edge limiters: per-source-IP connection limits,
//! token-bucket rate limits, and auth-failure tracking.
//!
//! all per-IP budgets are HIERARCHICAL for IPv6 — a source
//! is keyed at three levels (/64, /56, /48) and must have budget at
//! EVERY level, so one allocation can no longer multiply its budget by
//! the number of addresses it controls (the #197 residual: a /56 holds
//! 256 /64s). IPv4 keeps single-level keying: addresses are scarce
//! (rotation is expensive) and coarser keys would punish CGNAT shares.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// Upper bound for per-IP tracker maps (rate buckets, failure windows) so a
/// botnet cannot grow memory without bound. On overflow the OLDEST entries
/// are evicted — never a wholesale clear, which would reset every
/// client's rate bucket and auth-failure counter at once. With /64 keying
/// reaching this needs 10k distinct /64 networks, not 10k addresses;
/// hierarchical keying adds up to two shared coarser entries
/// per IPv6 source, which are shared across many /64s and grow far slower.
const MAX_TRACKED_IPS: usize = 10_000;

/// Evict the oldest ~10% of entries when the map is over the cap.
/// `age` extracts the recency timestamp from a value. Evicting a batch
/// (not one entry) keeps the O(n) scan off the hot path while over the
/// cap. Idle entries go first — an active attacker's bucket stays recent
/// and keeps its (empty) state, which is exactly the semantics a
/// wholesale clear destroyed.
fn evict_oldest<K, V>(map: &mut HashMap<K, V>, age: impl Fn(&V) -> Instant)
where
    K: Eq + std::hash::Hash + Copy,
{
    if map.len() <= MAX_TRACKED_IPS {
        return;
    }
    let remove_count = (map.len() / 10).max(1);
    let mut by_age: Vec<(Instant, K)> = map.iter().map(|(k, v)| (age(v), *k)).collect();
    by_age.sort_unstable_by_key(|(t, _)| *t);
    for (_, k) in by_age.into_iter().take(remove_count) {
        map.remove(&k);
    }
}

/// Limiter key for a source address: canonicalize FIRST (IPv4-mapped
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

/// Hierarchy level key: the masked network address TOGETHER
/// with its prefix length. The prefix is part of the key because different
/// levels can mask to the same address — 2001:db8::1 yields 2001:db8:: at
/// /64, /56 and /48 — and without it the levels would share one map entry
/// and multiply-count every operation. IPv4 uses a single level (prefix 32).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LevelKey {
    addr: IpAddr,
    prefix: u8,
}

/// IPv6 hierarchy levels, finest to coarsest, and the cap
/// multiplier per level. A limiter's configured (or derived)
/// value applies at the finest level; coarser levels get value ×
/// LEVEL_MULT[level]. Fixed constants (no knobs).
///
/// Multipliers [1, 4, 16]: the
/// coarse caps must stay meaningful next to the DERIVED base values —
/// with handshakes/ip = 2×C, a ×64 /48 multiplier would let one /48
/// hold 128×C slots and fill any sane global backstop alone. [1,4,16]
/// keeps the fill ratios honest: the global handshake backstop
/// (256×C = 128× the per-IP cap) takes 128 /64s, 32 /56s or 8 /48s —
/// many distinct /48s must not fill it alone.
const IPV6_LEVEL_PREFIX: [u8; 3] = [64, 56, 48];
const LEVEL_MULT: [usize; 3] = [1, 4, 16];

/// Zero all bits of an IPv6 address beyond `prefix` bits.
fn mask_v6(octets: &mut [u8; 16], prefix: u8) {
    let p = prefix as usize;
    for (i, byte) in octets.iter_mut().enumerate() {
        let start = i * 8;
        if start >= p {
            *byte = 0;
        } else if start + 8 > p {
            let keep = p - start; // 1..=7 bits kept in this byte
            *byte &= 0xFFu8 << (8 - keep);
        }
    }
}

/// Hierarchical limiter keys: IPv4 yields its single
/// canonical key (unchanged behavior); IPv6 yields three keys — the
/// /64, /56 and /48 networks containing the address, finest first.
/// Every budget limiter checks ALL returned levels.
pub(crate) fn hier_keys(ip: IpAddr) -> Vec<LevelKey> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => vec![LevelKey {
            addr: IpAddr::V4(v4),
            prefix: 32,
        }],
        IpAddr::V6(v6) => IPV6_LEVEL_PREFIX
            .iter()
            .map(|prefix| {
                let mut octets = v6.octets();
                mask_v6(&mut octets, *prefix);
                LevelKey {
                    addr: IpAddr::V6(Ipv6Addr::from(octets)),
                    prefix: *prefix,
                }
            })
            .collect(),
    }
}

/// Cap for one hierarchy level: the configured value times the level
/// multiplier (saturating — config validation bounds the base values).
fn level_cap(base: usize, level: usize) -> usize {
    base.saturating_mul(LEVEL_MULT[level])
}

// ---------------------------------------------------------------------------
// Hierarchical per-source counter
// ---------------------------------------------------------------------------

/// Shared hierarchical per-source counter. One acquire checks every level
/// (IPv6 sources occupy /64, /56 and /48) and increments only when all
/// levels have budget; the permit releases on drop and removes zeroed
/// entries, so address rotation cannot grow the map without bound — an
/// entry exists only while a slot is held. `limit == 0` disables the
/// counter (every acquire succeeds, nothing is counted).
pub struct HierCounter {
    limit: usize,
    counts: Mutex<HashMap<LevelKey, usize>>,
}

/// A held slot; releases on drop.
pub struct HierPermit {
    counter: Arc<HierCounter>,
    keys: Vec<LevelKey>,
}

impl HierCounter {
    pub fn new(limit: usize) -> Self {
        HierCounter {
            limit,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Acquire one slot for `ip`. Returns None when this source (at ANY
    /// hierarchy level) already holds its level's cap.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<HierPermit> {
        if self.limit == 0 {
            // Disabled budget: a permit with no keys — Drop's decrement
            // loop over empty keys is a no-op.
            return Some(HierPermit {
                counter: Arc::clone(self),
                keys: Vec::new(),
            });
        }
        let keys = hier_keys(ip);
        let mut counts = self.counts.lock();
        // Check every level first; increment only when all have budget.
        for (level, key) in keys.iter().enumerate() {
            if counts.get(key).copied().unwrap_or(0) >= level_cap(self.limit, level) {
                return None;
            }
        }
        for key in &keys {
            *counts.entry(*key).or_insert(0) += 1;
        }
        drop(counts);
        Some(HierPermit {
            counter: Arc::clone(self),
            keys,
        })
    }

    /// Current number of tracked entries (test/inspection helper). With
    /// hierarchical keying an IPv6 source occupies up to three entries.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.counts.lock().len()
    }
}

impl Drop for HierPermit {
    fn drop(&mut self) {
        // no `armed` flag — the disabled-budget permit carries empty
        // keys, so this loop is a no-op for it.
        let mut counts = self.counter.counts.lock();
        for key in &self.keys {
            if let Some(count) = counts.get_mut(key) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(key);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-source stream budget within one client connection
// ---------------------------------------------------------------------------

/// per-source-IP stream budget WITHIN one client connection. The
/// per-client stream pool (`max_streams_per_client`) is shared by ALL of
/// the client's routes — without a per-source cap, a few addresses
/// holding idle (passthrough) streams fill the pool and starve every
/// other route of that client.
///
/// Implemented on the shared `HierCounter`; `limit == 0` disables the
/// budget (every acquire succeeds, nothing is counted).
pub struct IpStreamBudget {
    inner: Arc<HierCounter>,
}

/// A held per-source stream slot; releases on drop.
pub struct IpStreamPermit {
    _permit: HierPermit,
}

impl IpStreamBudget {
    pub fn new(limit: usize) -> Self {
        IpStreamBudget {
            inner: Arc::new(HierCounter::new(limit)),
        }
    }

    /// Acquire one stream slot for `ip`. Returns None when this source
    /// (at ANY hierarchy level) already holds its level's cap of streams
    /// on this client connection.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpStreamPermit> {
        self.inner
            .acquire(ip)
            .map(|permit| IpStreamPermit { _permit: permit })
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inner.tracked()
    }
}

// ---------------------------------------------------------------------------
// Edge limiters (issues,)
// ---------------------------------------------------------------------------

/// Per-source-IP concurrent connection limit. The guard decrements on drop,
/// so a connection slot is held for exactly the connection's lifetime.
///
/// unlike the rate/failure maps, the count map deliberately has NO
/// MAX_TRACKED_IPS bound — an entry exists only while a connection is
/// open (guards self-remove on drop), so the map is bounded by actual
/// open connections (each already holding a socket and a task), not by
/// history. A cap here would evict live accounting and corrupt the
/// per-IP counts, protecting nothing.
///
/// Implemented on the shared `HierCounter`.
pub struct ConnLimiter {
    inner: Arc<HierCounter>,
}

pub struct ConnGuard {
    _permit: HierPermit,
}

impl ConnLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            inner: Arc::new(HierCounter::new(max)),
        }
    }

    /// Acquire one connection slot for `ip`. Checks every hierarchy
    /// level first and increments only when all have budget, so a
    /// source needs room at /64, /56 and /48 simultaneously.
    /// IPv4 uses a single level.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        self.inner
            .acquire(ip)
            .map(|permit| ConnGuard { _permit: permit })
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inner.tracked()
    }
}

/// Per-source-IP token bucket. `burst` is ten seconds of rate (min 5), so
/// short legitimate bursts (a browser opening connections, a stack
/// restarting) pass while sustained floods are held to the configured rate.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<LevelKey, Bucket>>,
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

    /// Hierarchical token bucket: every level has its own
    /// bucket with rate and burst scaled by the level multiplier. All
    /// levels are refilled and checked first; tokens are consumed only
    /// when EVERY level passes, so a rejected request consumes nothing.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// `allow` at an injected time (injected-time API matching the
    /// machine paradigm — tests drive the clock instead of sleeping).
    pub fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let keys = hier_keys(ip);
        let mut buckets = self.buckets.lock();
        evict_oldest(&mut buckets, |b| b.last);
        for (level, key) in keys.iter().enumerate() {
            let mult = LEVEL_MULT[level] as f64;
            let burst = self.burst * mult;
            let rate = self.rate_per_sec * mult;
            let b = buckets.entry(*key).or_insert_with(|| Bucket {
                tokens: burst,
                last: now,
            });
            b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rate).min(burst);
            b.last = now;
            if b.tokens < 1.0 {
                return false;
            }
        }
        for key in &keys {
            if let Some(b) = buckets.get_mut(key) {
                b.tokens -= 1.0;
            }
        }
        true
    }
}

/// Per-source-IP bad-token failure counter over a fixed window.
/// Over the threshold, bad-token handshakes get 429 instead of 401; valid
/// tokens are never affected (a successful auth resets the counter).
pub struct FailureTracker {
    threshold: u32,
    window: Duration,
    inner: Mutex<HashMap<LevelKey, FailWindow>>,
}

struct FailWindow {
    count: usize,
    /// fixed-window start — solely for window expiry.
    start: Instant,
    /// last recorded failure — the eviction age, so an old-but-active
    /// window is not evicted ahead of newer idle entries (which would
    /// reset its count and let a persistent attacker dodge the
    /// threshold).
    last_activity: Instant,
}

impl FailWindow {
    /// Record one failure at `now`: reset the window when it expired,
    /// then increment. Saturating at the usize ceiling — no debug
    /// panic, no release wrap. Returns the new count.
    fn record(&mut self, now: Instant, window: Duration) -> usize {
        if now.saturating_duration_since(self.start) > window {
            self.count = 0;
            self.start = now;
        }
        self.count = self.count.saturating_add(1);
        self.last_activity = now;
        self.count
    }
}

impl FailureTracker {
    pub fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold,
            window,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Threshold for one hierarchy level: usize throughout via the
    /// saturating level_cap helper, so large configured thresholds
    /// cannot truncate.
    fn level_threshold(&self, level: usize) -> usize {
        level_cap(self.threshold as usize, level)
    }

    /// Record a failure at every hierarchy level; returns true when ANY
    /// level is over its (multiplied) threshold.
    pub fn record(&self, ip: IpAddr) -> bool {
        self.record_at(ip, Instant::now())
    }

    /// `record` at an injected time (injected-time API matching the
    /// machine paradigm — tests drive the clock instead of sleeping).
    pub fn record_at(&self, ip: IpAddr, now: Instant) -> bool {
        let keys = hier_keys(ip);
        let mut inner = self.inner.lock();
        // eviction age is the LAST ACTIVITY, not the window start: an
        // old-but-active window must survive ahead of newer idle
        // entries.
        evict_oldest(&mut inner, |w| w.last_activity);
        let mut over = false;
        for (level, key) in keys.iter().enumerate() {
            let threshold = self.level_threshold(level);
            let w = inner.entry(*key).or_insert_with(|| FailWindow {
                count: 0,
                start: now,
                last_activity: now,
            });
            if w.record(now, self.window) > threshold {
                over = true;
            }
        }
        over
    }

    /// A successful auth resets the source's OWN (finest-level) counter.
    /// Coarser levels keep aggregating the prefix-wide bad-token rate and
    /// reset themselves when their window expires — removing shared keys
    /// here would let one valid token wipe a whole prefix's throttle
    /// state. (Throttling only changes bad-token responses 401 → 429;
    /// valid tokens are never affected.)
    pub fn reset(&self, ip: IpAddr) {
        // Finest level only (the source's own /64 or IPv4 address).
        self.inner.lock().remove(&hier_keys(ip)[0]);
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
        assert_eq!(limiter.tracked(), 0);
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
        // 1 token/sec -> burst = max(5, 1*10) = 10. injected time
        // (allow_at), no real sleeps.
        let t0 = Instant::now();
        let limiter = RateLimiter::new(1.0);
        for _ in 0..10 {
            assert!(limiter.allow_at(ip(1), t0));
        }
        assert!(!limiter.allow_at(ip(1), t0));
        let after_1s = t0 + Duration::from_secs(1);
        assert!(
            limiter.allow_at(ip(1), after_1s),
            "one token refilled after 1s"
        );
        assert!(!limiter.allow_at(ip(1), after_1s));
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
    fn failure_tracker_threshold_does_not_truncate() {
        // the level threshold is computed in usize via level_cap, so large
        // configured thresholds cannot truncate (u32::MAX × 16 would
        // wrap mod 2^32 in a u32 cast).
        let tracker = FailureTracker::new(u32::MAX, Duration::from_secs(60));
        assert_eq!(tracker.level_threshold(0), u32::MAX as usize);
        assert_eq!(tracker.level_threshold(1), 4 * u32::MAX as usize);
        assert_eq!(tracker.level_threshold(2), 16 * u32::MAX as usize);
    }

    #[test]
    fn fail_window_counter_saturates_instead_of_overflowing() {
        // Direct method test at the usize ceiling: on 64-bit an
        // ordinary +1 would silently pass a u32::MAX-pinned white-box
        // test, so the saturation is pinned at usize::MAX itself.
        // saturating_add must neither panic (debug) nor wrap (release).
        let now = Instant::now();
        let mut w = FailWindow {
            count: usize::MAX,
            start: now,
            last_activity: now,
        };
        assert_eq!(
            w.record(now, Duration::from_secs(60)),
            usize::MAX,
            "counter must stay saturated at the ceiling"
        );
        // ... and the over-threshold result follows from the count.
        let tracker = FailureTracker::new(5, Duration::from_secs(60));
        assert!(usize::MAX > tracker.level_threshold(0));
    }

    #[test]
    fn failure_tracker_window_expires() {
        // injected time (record_at), no real sleeps.
        let t0 = Instant::now();
        let tracker = FailureTracker::new(1, Duration::from_millis(50));
        assert!(!tracker.record_at(ip(1), t0));
        assert!(tracker.record_at(ip(1), t0));
        let after_window = t0 + Duration::from_millis(60);
        assert!(
            !tracker.record_at(ip(1), after_window),
            "window expired -> counter reset"
        );
    }

    #[test]
    fn failure_tracker_overflow_evicts_oldest_not_all() {
        // overflow must not wipe every counter. A recently active IP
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
    fn failure_tracker_eviction_spares_old_but_active_windows() {
        // eviction age is the LAST ACTIVITY, not the window start.
        // Setup: the active IP has an OLD window start but RECENT
        // activity; the idle fill entries sit between the two in
        // time. Evicting by window start would remove the active
        // window first and reset its count (attacker dodges the
        // threshold); evicting by last activity removes the idle
        // entries first.
        let t0 = Instant::now();
        let tracker = FailureTracker::new(2, Duration::from_secs(3600));
        let active = ip(1);
        // old window start, count 1.
        tracker.record_at(active, t0);
        // idle entries NEWER than the active window's start.
        for i in 0..9000u32 {
            tracker.record_at(fill_ip(11, i), t0 + Duration::from_secs(100));
        }
        // active again: count 2 (at threshold, still 401), window
        // start unchanged (window not expired), last activity recent.
        tracker.record_at(active, t0 + Duration::from_secs(200));
        // new idle entries push the map over the cap and force
        // evictions — the idle batch must go first, not the active
        // window.
        for i in 0..2000u32 {
            tracker.record_at(fill_ip(12, i), t0 + Duration::from_secs(300));
        }
        // the active window survived with its count: the next failure
        // trips the threshold (429). Had it been evicted, the count
        // would have restarted at 1 (still 401).
        assert!(
            tracker.record_at(active, t0 + Duration::from_secs(400)),
            "old-but-active window keeps its count across overflow evictions"
        );
    }

    #[test]
    fn rate_limiter_overflow_evicts_oldest_not_all() {
        // an exhausted bucket of a recently active IP must not be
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
        // rotating source addresses inside a /64 must not bypass limits.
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
        // The trap: without canonicalizing first, ::ffff:a.b.c.d and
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
        // 25 same-IP clients (a docker-host boot burst) against a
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
        // one source's flood holds only its OWN handshake slots —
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
        // one source holds at most `limit` streams on a client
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
        // Four sources, but IPv6 sources occupy three level entries each
        // (/64 + /56 + /48): 1 + 1 + 3 + 3 = 8 entries.
        assert_eq!(budget.tracked(), 8, "four sources tracked hierarchically");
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
        // limit 0 = off — every acquire succeeds, nothing counted.
        let budget = Arc::new(IpStreamBudget::new(0));
        let held: Vec<_> = (0..100).map(|_| budget.acquire(ip(1)).unwrap()).collect();
        assert_eq!(held.len(), 100);
        assert_eq!(budget.tracked(), 0, "disabled budget tracks nothing");
    }

    #[test]
    fn ip_stream_budget_canonicalizes_mapped_addresses() {
        // :ffff:a.b.c.d and a.b.c.d share one budget (keying).
        let budget = Arc::new(IpStreamBudget::new(1));
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let _p = budget.acquire(v4).unwrap();
        assert!(
            budget.acquire(mapped).is_none(),
            "mapped and plain IPv4 share the budget"
        );
    }

    // ------------------------------------------------------------------
    // hierarchical /64 → /56 → /48 keying
    // ------------------------------------------------------------------

    /// IPv6 test address with variable bytes: b4 varies the /48, b6 the
    /// /56 within a /48, b7 the /64 within a /56. Base 2001:db8::.
    fn v6_in(b4: u8, b6: u8, b7: u8) -> IpAddr {
        IpAddr::from([
            0x20, 0x01, 0x0d, 0xb8, b4, 0, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
    }

    #[test]
    fn hier_keys_masks_ipv6_to_64_56_48() {
        let keys = hier_keys(v6_in(0xAB, 0xCD, 0xEF));
        assert_eq!(keys.len(), 3);
        // /64 keeps the first 8 bytes, /56 the first 7, /48 the first 6
        // (the test address already has zeros beyond byte 7). The prefix
        // is part of the key: all three masked addresses here are
        // distinct, but for e.g. 2001:db8::1 they would coincide — the
        // prefix keeps the levels in separate map entries.
        assert_eq!(
            keys[0],
            LevelKey {
                addr: v6_in(0xAB, 0xCD, 0xEF),
                prefix: 64
            }
        );
        assert_eq!(
            keys[1],
            LevelKey {
                addr: v6_in(0xAB, 0xCD, 0),
                prefix: 56
            }
        );
        assert_eq!(
            keys[2],
            LevelKey {
                addr: v6_in(0xAB, 0, 0),
                prefix: 48
            }
        );
        // Levels that mask to the same address stay distinct keys:
        let low = hier_keys(v6_in(0, 0, 0)); // 2001:db8::
        assert_eq!(low.len(), 3);
        assert_eq!(low[0].addr, low[1].addr);
        assert_eq!(low[1].addr, low[2].addr);
        assert_ne!(low[0], low[1]);
        assert_ne!(low[1], low[2]);
        // IPv4 keeps a single level, unchanged; canonicalization first.
        assert_eq!(
            hier_keys(ip(7)),
            vec![LevelKey {
                addr: ip(7),
                prefix: 32
            }]
        );
        let mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
        assert_eq!(
            hier_keys(mapped),
            vec![LevelKey {
                addr: ip(7),
                prefix: 32
            }]
        );
    }

    #[test]
    fn hierarchical_conn_limiter_aggregates_64s_within_56() {
        // Cap 1 per level → /64 cap 1, /56 cap 4 (×4), /48 cap 16 (×16).
        let limiter = Arc::new(ConnLimiter::new(1));
        // Four distinct /64s inside one /56, one guard each:
        let held: Vec<_> = (1..=4u8)
            .map(|b7| limiter.try_acquire(v6_in(0, 0, b7)).unwrap())
            .collect();
        // A fifth /64 in the same /56 has a fresh /64 budget, but the
        // /56 level is full (4 = 1 × 4) — the hierarchy binds (#197
        // closed):
        assert!(
            limiter.try_acquire(v6_in(0, 0, 5)).is_none(),
            "/56 level aggregates its /64s"
        );
        // A different /56 in the same /48 is unaffected:
        assert!(
            limiter.try_acquire(v6_in(0, 1, 1)).is_some(),
            "other /56 unaffected"
        );
        drop(held);
    }

    #[test]
    fn hierarchical_conn_limiter_aggregates_56s_within_48() {
        // Cap 1 per level → /48 cap 16 (×16).
        let limiter = Arc::new(ConnLimiter::new(1));
        // 16 distinct /56s inside one /48 (byte 6 varies), one guard each:
        let held: Vec<_> = (0..16u8)
            .map(|b6| limiter.try_acquire(v6_in(0, b6, 1)).unwrap())
            .collect();
        // A 17th /56 in the same /48 is refused at the /48 level:
        assert!(
            limiter.try_acquire(v6_in(0, 16, 1)).is_none(),
            "/48 level aggregates its /56s"
        );
        // A different /48 (byte 4 varies) is unaffected:
        assert!(
            limiter.try_acquire(v6_in(1, 0, 1)).is_some(),
            "other /48 unaffected"
        );
        drop(held);
    }

    #[test]
    fn hierarchical_rate_limiter_aggregates_within_56() {
        // 0.1 tokens/sec → burst 5 at /64, 20 at /56 (×4), 80 at /48.
        let limiter = RateLimiter::new(0.1);
        // Exhaust five tokens from each of four /64s in one /56:
        for b7 in 1..=4u8 {
            for _ in 0..5 {
                assert!(limiter.allow(v6_in(0, 0, b7)));
            }
        }
        // 20 tokens consumed at the /56 level (cap 20): a fresh /64 in
        // the same /56 is throttled even though its own bucket is full:
        assert!(
            !limiter.allow(v6_in(0, 0, 5)),
            "/56 level aggregates its /64s' rates"
        );
        // A different /56 has its own budget:
        assert!(limiter.allow(v6_in(0, 1, 1)), "other /56 unaffected");
    }

    #[test]
    fn hierarchical_failure_tracker_aggregates_within_56() {
        // Threshold 2 → /64 threshold 2, /56 threshold 8 (×4).
        let tracker = FailureTracker::new(2, Duration::from_secs(60));
        // 8 bad tokens spread over four /64s in one /56 (2 each) —
        // every /64 stays at its own threshold (not over):
        for b7 in 1..=4u8 {
            assert!(!tracker.record(v6_in(0, 0, b7)));
            assert!(!tracker.record(v6_in(0, 0, b7)));
        }
        // The 9th failure — from a fresh /64 in the same /56 — trips the
        // /56 level (8 + 1 > 8):
        assert!(
            tracker.record(v6_in(0, 0, 5)),
            "/56 level aggregates its /64s' failures"
        );
        // Once the /56 level trips, bad tokens from anywhere in the /56
        // are throttled until the window expires. A successful auth
        // resets only the source's own /64 counter — the shared /56
        // aggregate keeps counting:
        tracker.reset(v6_in(0, 0, 1));
        assert!(
            tracker.record(v6_in(0, 0, 1)),
            "prefix-wide throttle survives another source's reset"
        );
        // Own-/64 reset works when the prefix aggregate is not over:
        let tracker2 = FailureTracker::new(2, Duration::from_secs(60));
        tracker2.record(v6_in(0, 0, 1));
        tracker2.record(v6_in(0, 0, 1));
        tracker2.reset(v6_in(0, 0, 1));
        assert!(!tracker2.record(v6_in(0, 0, 1)), "own /64 counter reset");
    }

    #[test]
    fn hierarchical_ip_stream_budget_aggregates_within_56() {
        // Limit 2 → /64 cap 2, /56 cap 8 (×4).
        let budget = Arc::new(IpStreamBudget::new(2));
        // 8 permits spread over four /64s in one /56 (2 each):
        let mut held = Vec::new();
        for b7 in 1..=4u8 {
            held.push(budget.acquire(v6_in(0, 0, b7)).unwrap());
            held.push(budget.acquire(v6_in(0, 0, b7)).unwrap());
        }
        // A fresh /64 in the same /56 is refused at the /56 level:
        assert!(
            budget.acquire(v6_in(0, 0, 5)).is_none(),
            "/56 level aggregates its /64s' streams"
        );
        // A different /56 is unaffected:
        let other = budget.acquire(v6_in(0, 1, 1)).unwrap();
        drop(held);
        drop(other);
        assert_eq!(budget.tracked(), 0, "all level entries removed on drop");
    }
}
