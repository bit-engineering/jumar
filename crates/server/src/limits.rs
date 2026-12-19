//! Edge limiters (issues #13, #3, #5): per-source-IP connection limits,
//! token-bucket rate limits, and auth-failure tracking.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Upper bound for per-IP tracker maps (rate buckets, failure windows) so a
/// botnet cannot grow memory without bound. Cleared wholesale when exceeded:
/// a brief, one-time reset of limits is acceptable at that scale.
const MAX_TRACKED_IPS: usize = 10_000;

// ---------------------------------------------------------------------------
// Edge limiters (issues #13, #3, #5)
// ---------------------------------------------------------------------------

/// Per-source-IP concurrent connection limit. The guard decrements on drop,
/// so a connection slot is held for exactly the connection's lifetime.
pub struct ConnLimiter {
    max: usize,
    counts: std::sync::Mutex<HashMap<IpAddr, usize>>,
}

pub struct ConnGuard {
    ip: IpAddr,
    limiter: Arc<ConnLimiter>,
}

impl ConnLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            counts: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut counts = self.counts.lock().unwrap();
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
        let mut counts = self.limiter.counts.lock().unwrap();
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
    buckets: std::sync::Mutex<HashMap<IpAddr, Bucket>>,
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
            buckets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() > MAX_TRACKED_IPS {
            buckets.clear();
        }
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
    inner: std::sync::Mutex<HashMap<IpAddr, FailWindow>>,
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
            inner: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Record a failure; returns true when the IP is over the threshold.
    pub fn record(&self, ip: IpAddr) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.len() > MAX_TRACKED_IPS {
            inner.clear();
        }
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
        self.inner.lock().unwrap().remove(&ip);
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
        assert!(limiter.counts.lock().unwrap().is_empty());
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
}
