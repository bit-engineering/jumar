//! Shared timing constants: values used by both binaries live
//! here once, so the server and client adapters cannot drift apart.

use std::time::Duration;

/// Control-channel driver tick: both adapters advance their machine on
/// this interval so deadlines and pending queues are serviced even when
/// no frame arrives.
pub const DRIVER_TICK: Duration = Duration::from_millis(500);

/// Yamux close handshake at teardown: drain inbound frames briefly so
/// the peer's close and any in-flight frames are seen…
pub const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(300);

/// …then bound the close itself before the socket is dropped.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Default pre-auth handshake deadline (server limits): one total
/// budget for TLS + HTTP upgrade + Hello on an inbound control
/// connection. One home today; defined here next to the other shared
/// defaults so a future second home cannot drift.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default liveness timeout: the v4 ping/pong deadline both binaries
/// derive their ping schedule from. Shared by the server limits
/// default, the machine Config default and the client config default —
/// one constant so the three homes cannot drift apart.
pub const DEFAULT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(15);

/// Default stream-idle timeout: an edge stream without traffic for
/// this long is closed. Shared by the server limits default and the
/// client config default.
pub const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// TCP keepalive parameters: detect silently dead peers (NAT
/// idle timeouts, router reconnects) on accepted edge sockets and the
/// client's control connection alike. Best effort — the v4 ping/pong
/// liveness is the primary mechanism (PROTOCOL.md §4.4).
pub const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
pub const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Stream-count and aggregate-receive-window budget for the yamux
/// data plane, shared by both peers so the two adapters cannot drift
/// apart. `data_stream_cap` is the local side's derived concurrent
/// data-stream cap (server: max_streams_per_client, client:
/// max_inbound_streams — both 4×V); the budget adds the ONE control
/// stream every connection carries and sizes the aggregate receive
/// window to give every allowed stream its initial credit
/// (`stream_credit` — yamux's DEFAULT_CREDIT, passed in so common
/// stays transport-agnostic).
///
/// Yamux counts ALL active streams of a connection against
/// max_num_streams (both directions) and terminates the connection
/// when an incoming open exceeds it, and its setters assert
/// window >= streams × credit — so cap and window are sized together
/// here. Worst-case receive buffering per connection is the window:
/// (4×V + 1) × 256 KiB ≈ 64 MiB at the default V=64, instead of the
/// 1 GiB yamux default. With matched configs each side's application
/// cap refuses earlier, so only a malicious or V-mismatched peer can
/// reach the transport-level cap (see THREAT-MODEL.md).
pub fn data_plane_stream_budget(data_stream_cap: usize, stream_credit: usize) -> (usize, usize) {
    let streams = data_stream_cap.saturating_add(1);
    (streams, streams.saturating_mul(stream_credit))
}

/// Best-effort TCP keepalive so silently dead peers are noticed (NAT
/// idle timeouts, router reconnects). The v4 ping/pong liveness is the
/// primary mechanism (PROTOCOL.md §4.4); this is the backstop for
/// half-open TCP. Failures are ignored — keepalive is hardening, not a
/// correctness mechanism. One helper so a tuning change lands once.
pub fn set_tcp_keepalive(stream: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_plane_budget_adds_control_stream_and_sizes_window() {
        // default V=64: 4×V data streams + 1 control stream, window
        // gives every allowed stream its initial 256 KiB credit.
        let credit = 256 * 1024;
        let (streams, window) = data_plane_stream_budget(256, credit);
        assert_eq!(streams, 257);
        assert_eq!(window, 257 * credit);
        // the yamux setter invariant holds by construction:
        // window >= streams × credit.
        assert!(window >= streams * credit);
        // saturation instead of overflow on absurd caps.
        let (streams, window) = data_plane_stream_budget(usize::MAX, credit);
        assert_eq!(streams, usize::MAX);
        assert_eq!(window, usize::MAX);
    }
}
