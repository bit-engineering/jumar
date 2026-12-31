//! Bounded aggregation for high-volume edge rejection logs.
//!
//! Per-connection warnings let an unauthenticated flood crowd out legitimate
//! journald/Docker entries. Call sites record a FIXED reason and source IP;
//! one timer flushes each non-empty reason every 10 s with its total count
//! and best-effort top source (explicitly flagged after eviction).
//! Peer-controlled hostnames, error strings and offered protocol versions
//! never become aggregator keys or raw log fields.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jumar_common::logging::{sanitize_log_field, warn};

use crate::limits::limit_key;

pub const FLUSH_INTERVAL: Duration = Duration::from_secs(10);
const MAX_SOURCES_PER_REASON: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EdgeRejectReason {
    ConnectionRate,
    ConnectionLimit,
    DataConnectionLimit,
    HandshakePerIpLimit,
    HandshakeGlobalLimit,
    TlsHandshakeFailed,
    TlsHandshakeTimeout,
    MissingSni,
    InvalidSni,
    NoRoute,
    RouteLookupDeadline,
    StreamLimit,
    StreamLimitPerIp,
    OwnerGone,
    StreamOpenTimeout,
    SendOpenFrameFailed,
    ControlOnlyMisconfiguration,
    ControlHeaderDeadline,
    ControlHeaderTooLarge,
    ControlHeaderUnparseable,
    ControlRateLimit,
    UnsupportedVersion,
    AuthFailed,
    AuthThrottled,
    PrincipalConnectionLimit,
    ControlConnectionLimit,
}

impl EdgeRejectReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionRate => "connection_rate_limit",
            Self::ConnectionLimit => "concurrent_connection_limit",
            Self::DataConnectionLimit => "global_data_connection_limit",
            Self::HandshakePerIpLimit => "per_ip_handshake_limit",
            Self::HandshakeGlobalLimit => "global_handshake_limit",
            Self::TlsHandshakeFailed => "tls_handshake_failed",
            Self::TlsHandshakeTimeout => "tls_handshake_timeout",
            Self::MissingSni => "missing_sni",
            Self::InvalidSni => "invalid_sni",
            Self::NoRoute => "no_route",
            Self::RouteLookupDeadline => "route_lookup_deadline",
            Self::StreamLimit => "stream_limit",
            Self::StreamLimitPerIp => "per_ip_stream_limit",
            Self::OwnerGone => "owner_gone",
            Self::StreamOpenTimeout => "stream_open_timeout",
            Self::SendOpenFrameFailed => "send_open_frame_failed",
            Self::ControlOnlyMisconfiguration => "control_only_misconfiguration",
            Self::ControlHeaderDeadline => "control_header_deadline",
            Self::ControlHeaderTooLarge => "control_header_too_large",
            Self::ControlHeaderUnparseable => "control_header_unparseable",
            Self::ControlRateLimit => "control_handshake_rate_limit",
            Self::UnsupportedVersion => "unsupported_protocol_version",
            Self::AuthFailed => "auth_failed",
            Self::AuthThrottled => "auth_failure_threshold",
            Self::PrincipalConnectionLimit => "principal_control_connection_limit",
            Self::ControlConnectionLimit => "global_control_connection_limit",
        }
    }
}

#[derive(Default)]
pub struct EdgeLog {
    windows: Mutex<HashMap<EdgeRejectReason, Window>>,
}

struct Window {
    started: Instant,
    count: u64,
    sources: HashMap<IpAddr, Source>,
    /// Best evicted candidate, retained so rotation cannot simply erase a
    /// heavy source. Overflow is explicitly flagged in the summary.
    retired_top: Option<(IpAddr, Source)>,
    sources_evicted: bool,
    /// Optional hex-encoded bounded diagnostic, never a map key.
    last_detail: Option<String>,
}

#[derive(Clone, Copy)]
struct Source {
    count: u64,
    last: Instant,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            count: 0,
            sources: HashMap::new(),
            retired_top: None,
            sources_evicted: false,
            last_detail: None,
        }
    }

    fn record(&mut self, ip: IpAddr, now: Instant, detail: Option<&str>) {
        self.count = self.count.saturating_add(1);
        if let Some(detail) = detail {
            self.last_detail = Some(encode_detail(detail));
        }
        let ip = limit_key(ip);
        // Take a returning retired candidate BEFORE eviction: the eviction
        // batch may replace self.retired_top with a different source, but it
        // must not destroy the returning source's saved count.
        let retired = if self
            .retired_top
            .as_ref()
            .is_some_and(|(retired_ip, _)| *retired_ip == ip)
        {
            self.retired_top.take()
        } else {
            None
        };
        if !self.sources.contains_key(&ip) && self.sources.len() >= MAX_SOURCES_PER_REASON {
            // Bound every fixed reason independently. Evict the oldest ~10%
            // in batches, preserving the strongest evicted candidate. Exact
            // all-time top-k is impossible with bounded memory under
            // unlimited rotation, so summaries flag this approximation.
            self.sources_evicted = true;
            let remove_count = (self.sources.len() / 10).max(1);
            let mut by_age: Vec<(Instant, IpAddr)> = self
                .sources
                .iter()
                .map(|(ip, source)| (source.last, *ip))
                .collect();
            by_age.sort_unstable_by_key(|(last, _)| *last);
            for (_, ip) in by_age.into_iter().take(remove_count) {
                if let Some(source) = self.sources.remove(&ip) {
                    self.retire(ip, source);
                }
            }
        }
        // Merge the saved count instead of resetting a returning source.
        let source = self.sources.entry(ip).or_insert_with(|| {
            retired.map(|(_, source)| source).unwrap_or(Source {
                count: 0,
                last: now,
            })
        });
        source.count = source.count.saturating_add(1);
        source.last = now;
    }

    fn retire(&mut self, ip: IpAddr, source: Source) {
        let replace = match self.retired_top.as_mut() {
            Some((retired_ip, retired)) if *retired_ip == ip => {
                retired.count = retired.count.saturating_add(source.count);
                retired.last = retired.last.max(source.last);
                return;
            }
            Some((_, retired)) => source.count > retired.count,
            None => true,
        };
        if replace {
            self.retired_top = Some((ip, source));
        }
    }

    fn summary(&self, reason: EdgeRejectReason, now: Instant) -> String {
        let top = self
            .sources
            .iter()
            .map(|(ip, source)| (*ip, *source))
            .chain(self.retired_top)
            .max_by_key(|(ip, source)| (source.count, source.last, *ip));
        let (top_source, top_count) = top
            .map(|(ip, source)| (format_source(ip), source.count))
            .unwrap_or_else(|| ("<none>".to_string(), 0));
        let mut summary = format!(
            "reason={} count={} window_secs={} top_source={} top_count={}",
            reason.as_str(),
            self.count,
            now.saturating_duration_since(self.started).as_secs(),
            top_source,
            top_count
        );
        if self.sources_evicted {
            summary.push_str(" top_source_approx=true");
        }
        if let Some(detail) = &self.last_detail {
            summary.push_str(&format!(" last_detail_hex={detail}"));
        }
        summary
    }
}

/// Encode a sanitized diagnostic as fixed-width hex. Unlike raw key=value
/// text, hex cannot inject whitespace, quotes, '=' or additional fields.
fn encode_detail(detail: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let sanitized = sanitize_log_field(detail, 128);
    let mut encoded = String::with_capacity(sanitized.len() * 2);
    for byte in sanitized.bytes() {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

fn format_source(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => ip.to_string(),
        IpAddr::V6(_) => format!("{ip}/64"),
    }
}

impl EdgeLog {
    /// Record one rejected connection without logging it individually.
    pub fn record(&self, reason: EdgeRejectReason, ip: IpAddr) {
        self.record_inner(reason, ip, Instant::now(), None);
    }

    /// Record with one bounded diagnostic value (requested SNI). The value
    /// is sanitized, capped and hex-encoded; it never becomes a map key or
    /// raw key=value log text.
    pub fn record_with_detail(&self, reason: EdgeRejectReason, ip: IpAddr, detail: &str) {
        self.record_inner(reason, ip, Instant::now(), Some(detail));
    }

    /// Record with an optional diagnostic value, so callers with an
    /// `Option<&str>` host don't repeat a Some/None match at each site.
    pub fn record_opt(&self, reason: EdgeRejectReason, ip: IpAddr, detail: Option<&str>) {
        self.record_inner(reason, ip, Instant::now(), detail);
    }

    #[cfg(test)]
    fn record_at(&self, reason: EdgeRejectReason, ip: IpAddr, now: Instant) {
        self.record_inner(reason, ip, now, None);
    }

    fn record_inner(
        &self,
        reason: EdgeRejectReason,
        ip: IpAddr,
        now: Instant,
        detail: Option<&str>,
    ) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows
            .entry(reason)
            .or_insert_with(|| Window::new(now))
            .record(ip, now, detail);
    }

    /// Flush all currently non-empty windows. The single server timer calls
    /// this every FLUSH_INTERVAL; tests inject the clock through flush_at.
    pub fn flush(&self) {
        for summary in self.flush_at(Instant::now()) {
            warn!("edge aggregate: {summary}");
        }
    }

    fn flush_at(&self, now: Instant) -> Vec<String> {
        let windows = {
            let mut guard = self.windows.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let mut summaries: Vec<(&'static str, String)> = windows
            .iter()
            .map(|(reason, window)| (reason.as_str(), window.summary(*reason, now)))
            .collect();
        summaries.sort_unstable_by_key(|(reason, _)| *reason);
        summaries.into_iter().map(|(_, summary)| summary).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    fn v6(last: u8) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
        ]))
    }

    #[test]
    fn flush_aggregates_count_and_top_source_then_starts_a_new_window() {
        let log = EdgeLog::default();
        let start = Instant::now();
        log.record_at(EdgeRejectReason::ConnectionRate, ip(1), start);
        log.record_at(
            EdgeRejectReason::ConnectionRate,
            ip(1),
            start + Duration::from_secs(1),
        );
        log.record_at(
            EdgeRejectReason::ConnectionRate,
            ip(2),
            start + Duration::from_secs(2),
        );

        let summaries = log.flush_at(start + Duration::from_secs(10));
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].contains("reason=connection_rate_limit"));
        assert!(summaries[0].contains("count=3"));
        assert!(summaries[0].contains("window_secs=10"));
        assert!(summaries[0].contains("top_source=10.0.0.1"));
        assert!(summaries[0].contains("top_count=2"));

        log.record_at(
            EdgeRejectReason::ConnectionRate,
            ip(2),
            start + Duration::from_secs(11),
        );
        let summaries = log.flush_at(start + Duration::from_secs(20));
        assert!(summaries[0].contains("count=1"));
        assert!(summaries[0].contains("top_source=10.0.0.2"));
    }

    #[test]
    fn ipv6_sources_are_aggregated_by_64() {
        let log = EdgeLog::default();
        let now = Instant::now();
        log.record_at(EdgeRejectReason::NoRoute, v6(1), now);
        log.record_at(EdgeRejectReason::NoRoute, v6(2), now);
        let summaries = log.flush_at(now + FLUSH_INTERVAL);
        assert!(summaries[0].contains("count=2"));
        assert!(summaries[0].contains("top_source=2001:db8::/64"));
        assert!(summaries[0].contains("top_count=2"));
    }

    #[test]
    fn flood_keeps_source_tracking_bounded_and_total_count_exact() {
        let log = EdgeLog::default();
        let now = Instant::now();
        for i in 0..2_000u32 {
            let octets = i.to_be_bytes();
            log.record_at(
                EdgeRejectReason::TlsHandshakeFailed,
                IpAddr::from([octets[1], octets[2], octets[3], 1]),
                now + Duration::from_millis(u64::from(i)),
            );
        }
        {
            let windows = log.windows.lock().unwrap();
            let window = windows.get(&EdgeRejectReason::TlsHandshakeFailed).unwrap();
            assert!(window.sources.len() <= MAX_SOURCES_PER_REASON);
            assert_eq!(window.count, 2_000);
        }
        let summaries = log.flush_at(now + Duration::from_secs(3));
        assert!(summaries[0].contains("count=2000"));
        assert!(summaries[0].contains("top_source_approx=true"));
        assert!(log.windows.lock().unwrap().is_empty());
    }

    #[test]
    fn rotation_preserves_heavy_top_candidate_and_flags_approximation() {
        let log = EdgeLog::default();
        let now = Instant::now();
        for _ in 0..300 {
            log.record_at(EdgeRejectReason::ConnectionRate, ip(1), now);
        }
        for i in 1..=256u16 {
            log.record_at(
                EdgeRejectReason::ConnectionRate,
                IpAddr::from([192, 0, (i >> 8) as u8, i as u8]),
                now + Duration::from_millis(u64::from(i)),
            );
        }
        let summaries = log.flush_at(now + Duration::from_secs(1));
        assert!(summaries[0].contains("count=556"));
        assert!(summaries[0].contains("top_source=10.0.0.1"));
        assert!(summaries[0].contains("top_count=300"));
        assert!(summaries[0].contains("top_source_approx=true"));
    }

    #[test]
    fn retired_source_count_merges_if_the_source_returns() {
        let now = Instant::now();
        let mut window = Window::new(now);
        window.retire(
            ip(1),
            Source {
                count: 300,
                last: now,
            },
        );
        window.record(ip(1), now + Duration::from_secs(1), None);
        assert_eq!(window.sources.get(&ip(1)).unwrap().count, 301);
        assert!(window.retired_top.is_none());
    }

    #[test]
    fn returning_retired_source_survives_a_full_map_eviction() {
        // Regression: eviction must not replace the retired candidate before
        // its saved count is taken for the returning source.
        let now = Instant::now();
        let returning = ip(1);
        let mut window = Window::new(now);
        window.retired_top = Some((
            returning,
            Source {
                count: 10,
                last: now,
            },
        ));
        for i in 0..MAX_SOURCES_PER_REASON {
            let source_ip = IpAddr::from([10, 2, (i >> 8) as u8, i as u8]);
            window.sources.insert(
                source_ip,
                Source {
                    count: if i == 0 { 20 } else { 1 },
                    last: now + Duration::from_secs(if i == 0 { 0 } else { 1 }),
                },
            );
        }

        window.record(returning, now + Duration::from_secs(2), None);
        for _ in 0..10 {
            window.record(returning, now + Duration::from_secs(3), None);
        }
        let summary = window.summary(
            EdgeRejectReason::ConnectionRate,
            now + Duration::from_secs(4),
        );
        assert!(summary.contains("top_source=10.0.0.1"), "{summary}");
        assert!(summary.contains("top_count=21"), "{summary}");
    }

    #[test]
    fn detail_is_hex_encoded_sanitized_and_capped() {
        let log = EdgeLog::default();
        let now = Instant::now();
        let detail = format!("bad\n x count=1 top_source=203.0.113.9 {}", "x".repeat(500));
        log.record_inner(
            EdgeRejectReason::TlsHandshakeFailed,
            ip(1),
            now,
            Some(&detail),
        );
        let summaries = log.flush_at(now + FLUSH_INTERVAL);
        assert!(summaries[0].contains("last_detail_hex=6261645c6e"));
        assert!(!summaries[0].contains("bad\n"));
        assert!(!summaries[0].contains('…'));
        assert_eq!(summaries[0].matches(" top_source=").count(), 1);
        assert!(summaries[0]
            .split_whitespace()
            .all(|field| field.contains('=')));
        assert!(summaries[0].len() < 512, "{}", summaries[0]);
    }

    #[test]
    fn reasons_have_independent_windows() {
        let log = EdgeLog::default();
        let now = Instant::now();
        log.record_at(EdgeRejectReason::MissingSni, ip(1), now);
        log.record_at(EdgeRejectReason::NoRoute, ip(2), now);
        let summaries = log.flush_at(now + FLUSH_INTERVAL);
        assert_eq!(summaries.len(), 2);
        assert!(summaries[0].contains("reason=missing_sni"));
        assert!(summaries[1].contains("reason=no_route"));
    }
}
