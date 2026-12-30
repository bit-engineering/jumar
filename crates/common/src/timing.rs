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
