//! The inbound (visitor) side of one connection (#239): the data-plane
//! stream-open rate limit, the concurrency permit, request-task
//! supervision and the shared data-plane config. A malicious server must
//! be throttled here — never able to kill the tunnel, spawn unbounded
//! tasks or flood the log.

use jumar_common::logging::{warn, LogBudget, LogDecision};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{ClientConfig, RouteConfig};
use jumar_common::control::frame;
use tokio::sync::Semaphore;

use crate::backend::{handle_request, DataPlaneConfig, OPEN_FRAME_TIMEOUT};

/// All inbound-visitor state of one connection.
pub struct InboundGate {
    host: String,
    port: u16,
    data_plane: DataPlaneConfig,
    /// #167/#176 step 4: stream-open RATE limit (token bucket). The
    /// semaphore below bounds concurrency only — without the bucket a
    /// malicious server could churn tasks/backend dials/logs at an
    /// unbounded rate.
    rate: frame::FrameRateLimit,
    /// #107/#137/#176 step 4: bound concurrent inbound streams (derived
    /// from expected_visitors_per_client) — without it a malicious server
    /// pins ~1 MiB per stalled open frame plus task overhead.
    streams: Arc<Semaphore>,
    max_inbound: usize,
    max_inbound_per_sec: u64,
    /// #265: shared LogBudget (first 8 events, one suppression notice,
    /// then silence) instead of hand-rolled counters — the saturating
    /// count inside LogBudget covers #143's overflow concern.
    rate_logs: LogBudget,
    stream_logs: LogBudget,
    /// #128/#247: a JoinSet reaps finished tasks itself (try_join_next on
    /// the tick) and aborts all remaining tasks on teardown/drop.
    tasks: tokio::task::JoinSet<()>,
}

impl InboundGate {
    pub fn new(
        config: &ClientConfig,
        routes: Arc<Vec<RouteConfig>>,
        edge_ip: Option<IpAddr>,
        host: &str,
        port: u16,
    ) -> Self {
        let max_inbound = config.max_inbound_streams();
        Self::with_limits(
            routes,
            edge_ip,
            host.to_string(),
            port,
            max_inbound,
            u32::try_from(max_inbound).unwrap_or(u32::MAX),
            config.max_inbound_streams_per_sec() as f64,
            config.backend_connect_timeout(),
            config.stream_idle_timeout(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_limits(
        routes: Arc<Vec<RouteConfig>>,
        edge_ip: Option<IpAddr>,
        host: String,
        port: u16,
        max_inbound: usize,
        rate_burst: u32,
        rate_refill_per_sec: f64,
        backend_connect_timeout: Duration,
        stream_idle_timeout: Duration,
    ) -> Self {
        // #168/#192: per-connection budget for ALL stream-open warnings in
        // handle_request (a malicious server must not flood the client log
        // via repeated StreamOpenV4 frames on any warning path).
        let proxy_log_budget = Arc::new(jumar_common::logging::LogTokens::new(8));
        Self {
            host,
            port,
            // #247: one data-plane config cloned into every inbound stream
            // task; the open-frame bound is its own constant, decoupled
            // from the control liveness knob (backend.rs::OPEN_FRAME_TIMEOUT).
            data_plane: DataPlaneConfig {
                routes,
                edge_ip,
                backend_connect_timeout,
                open_frame_timeout: OPEN_FRAME_TIMEOUT,
                stream_idle_timeout,
                proxy_log_budget,
            },
            rate: frame::FrameRateLimit::with_limits(rate_burst, rate_refill_per_sec),
            streams: Arc::new(Semaphore::new(max_inbound)),
            max_inbound,
            max_inbound_per_sec: rate_refill_per_sec as u64,
            rate_logs: LogBudget::first_then_suppress(8),
            stream_logs: LogBudget::first_then_suppress(8),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    /// Rate-limit, permit and spawn one visitor stream. A rejected stream
    /// is dropped with no task, no permit and no backend dial; the
    /// connection itself stays up (throttled, not killed).
    pub fn accept<S>(&mut self, stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let host = &self.host;
        let port = self.port;
        // #167: charge the data-plane rate bucket first — exceeding drops
        // the stream with a rate-limited warn (NOT a connection kill).
        if !self.rate.charge() {
            // #265: shared LogBudget policy instead of a hand-rolled counter.
            match self.rate_logs.check() {
                LogDecision::Log { .. } => warn!(
                    "connection to {host}:{port}: inbound stream rate limit ({} /s) exceeded — dropping stream (#167)",
                    self.max_inbound_per_sec
                ),
                LogDecision::Suppress => warn!(
                    "connection to {host}:{port}: further inbound stream rate rejections not logged (#167)"
                ),
                LogDecision::Silent => {}
            }
            return;
        }
        // #107: acquire the inbound-stream permit BEFORE spawning — no
        // task, no buffer, unless capacity exists. The open-frame deadline
        // (the fixed OPEN_FRAME_TIMEOUT, #247) bounds how long a permit
        // can be held by a stalled stream.
        match self.streams.clone().try_acquire_owned() {
            Ok(permit) => {
                // #128: the JoinSet holds the task — teardown aborts all
                // request tasks (yamux's Drop does not wake parked streams
                // in the Closing state, so without this the tasks would
                // leak across reconnects).
                self.tasks
                    .spawn(handle_request(stream, permit, self.data_plane.clone()));
            }
            Err(_) => {
                match self.stream_logs.check() {
                    LogDecision::Log { .. } => warn!(
                        "connection to {host}:{port}: inbound stream limit ({}) reached — dropping stream (#107)",
                        self.max_inbound
                    ),
                    LogDecision::Suppress => warn!(
                        "connection to {host}:{port}: further inbound stream rejections not logged (#107)"
                    ),
                    LogDecision::Silent => {}
                }
            }
        }
    }

    /// Reap finished request tasks so the set does not grow for the whole
    /// connection lifetime (#128). #259: consume the JoinResult — a
    /// panicked request task must not disappear silently at the next tick.
    pub fn reap(&mut self) {
        while let Some(result) = self.tasks.try_join_next() {
            if let Err(e) = result {
                warn!("inbound request task failed: {e}");
            }
        }
    }

    /// Abort all request tasks at teardown — yamux's Drop for Connection
    /// does not wake parked streams in the Closing/Closed states, so
    /// without this the tasks (and their backend sockets/permits) would
    /// survive the teardown and leak across reconnects. (JoinSet's own
    /// Drop would abort them too; explicit is clearer.)
    pub fn abort_all(&mut self) {
        self.tasks.abort_all();
    }

    /// Config reload changed only the routes (#91): new streams get the
    /// new route set.
    pub fn set_routes(&mut self, routes: Arc<Vec<RouteConfig>>) {
        self.data_plane.routes = routes;
    }

    /// #121/#151: non-route timing changes apply to NEW inbound streams
    /// immediately; existing streams keep their spawn-time timeouts.
    pub fn update_timing(&mut self, config: &ClientConfig) {
        self.data_plane.backend_connect_timeout = config.backend_connect_timeout();
        self.data_plane.stream_idle_timeout = config.stream_idle_timeout();
    }

    #[cfg(test)]
    pub fn data_plane_routes(&self) -> &Arc<Vec<RouteConfig>> {
        &self.data_plane.routes
    }

    #[cfg(test)]
    pub fn data_plane_timeouts(&self) -> (Duration, Duration) {
        (
            self.data_plane.backend_connect_timeout,
            self.data_plane.stream_idle_timeout,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(max_inbound: usize, rate_burst: u32, refill_per_sec: f64) -> InboundGate {
        InboundGate::with_limits(
            Arc::new(vec![]),
            None,
            "edge.example.com".to_string(),
            443,
            max_inbound,
            rate_burst,
            refill_per_sec,
            Duration::from_secs(5),
            Duration::from_secs(300),
        )
    }

    fn base_config() -> ClientConfig {
        ClientConfig {
            server_addr: "jumar.example.com".to_string(),
            client_id: "test-client".to_string(),
            token: "0123456789abcdef0123456789abcdef".to_string(),
            ca_cert: None,
            ca_cert_only: false,
            backend_connect_timeout_secs: 5,
            liveness_timeout_secs: 30,
            stream_idle_timeout_secs: 300,
            expected_visitors_per_client: 64,
            log: Default::default(),
            routes: vec![],
        }
    }

    #[tokio::test]
    async fn rate_limit_drops_streams_without_a_task_or_permit() {
        // Burst 1, no refill: the first stream passes, the second is
        // dropped by the rate bucket before any permit or task exists.
        let mut g = gate(4, 1, 0.0);
        let (a, _a_held) = tokio::io::duplex(64);
        let (b, _b_held) = tokio::io::duplex(64);
        g.accept(a);
        g.accept(b);
        assert_eq!(g.tasks.len(), 1);
    }

    #[tokio::test]
    async fn concurrency_limit_drops_when_the_rate_bucket_has_tokens() {
        // Rate bucket far from empty, semaphore of 1: the second stream
        // passes the rate check but finds no permit. The first task parks
        // on the open-frame read and holds its permit for the test.
        let mut g = gate(1, 100, 1000.0);
        let (a, _a_held) = tokio::io::duplex(64);
        let (b, _b_held) = tokio::io::duplex(64);
        g.accept(a);
        g.accept(b);
        assert_eq!(g.tasks.len(), 1);
    }

    #[tokio::test]
    async fn abort_all_reaps_every_request_task() {
        // #128 teardown contract: no request task survives the connection.
        let mut g = gate(4, 100, 1000.0);
        let (a, _a_held) = tokio::io::duplex(64);
        g.accept(a);
        assert_eq!(g.tasks.len(), 1);
        g.abort_all();
        tokio::task::yield_now().await;
        g.reap();
        assert_eq!(g.tasks.len(), 0);
    }

    #[test]
    fn update_timing_applies_to_new_streams() {
        // #121/#151: reloaded timeouts reach the data-plane config; the
        // open-frame bound stays the fixed constant.
        let mut g = gate(4, 4, 8.0);
        let mut config = base_config();
        config.backend_connect_timeout_secs = 7;
        config.stream_idle_timeout_secs = 42;
        g.update_timing(&config);
        assert_eq!(g.data_plane.backend_connect_timeout, Duration::from_secs(7));
        assert_eq!(g.data_plane.stream_idle_timeout, Duration::from_secs(42));
        assert_eq!(g.data_plane.open_frame_timeout, OPEN_FRAME_TIMEOUT);
    }

    #[test]
    fn set_routes_replaces_the_data_plane_routes() {
        let mut g = gate(4, 4, 8.0);
        let routes: Arc<Vec<RouteConfig>> = Arc::new(vec![]);
        g.set_routes(routes.clone());
        assert!(Arc::ptr_eq(&g.data_plane.routes, &routes));
    }
}
