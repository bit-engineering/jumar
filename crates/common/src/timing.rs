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
