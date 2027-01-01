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

/// Operational ceiling for the yamux aggregate receive window (4 GiB —
/// four times the former yamux default, allowing large legitimate
/// deployments while still catching absurd configs). Configs whose
/// derived budget exceeds it are rejected at validation instead of
/// silently unbounding the window at connection time.
pub const MAX_DATA_PLANE_WINDOW: usize = 1 << 32;

/// Stream-count and aggregate-receive-window budget for the yamux data
/// plane, shared by both peers so the two adapters cannot drift apart.
///
/// `app_stream_cap` is the local side's derived concurrent data-stream
/// cap (server: max_streams_per_client, client: max_inbound_streams —
/// both 4×V). `headroom` is the transport margin above that cap: yamux
/// counts ALL active streams (both directions) and TERMINATES the
/// connection when an incoming open arrives at the cap, so the cap must
/// sit above the application cap — the application semaphore is the
/// policy point with graceful, budgeted rejection and must never be
/// preempted by the transport. The budget adds the ONE control stream
/// every connection carries. `stream_credit` is the initial per-stream
/// receive credit (yamux's DEFAULT_CREDIT at both call sites); the
/// aggregate window gives every allowed stream its credit, so
/// worst-case receive buffering per connection is the window.
///
/// All arithmetic is CHECKED and the window is bounded by
/// MAX_DATA_PLANE_WINDOW: yamux's setters multiply unchecked, so
/// saturated values would panic (overflow-checked builds) or wrap the
/// setter assert and silently unbound the window (release builds).
/// Configs that cannot represent their budget are rejected at validation
/// on both peers (startup and, client-side, reload).
pub fn data_plane_stream_budget(
    app_stream_cap: usize,
    headroom: usize,
    stream_credit: usize,
) -> Result<(usize, usize), crate::config::ConfigError> {
    let streams = app_stream_cap
        .checked_add(headroom)
        .and_then(|s| s.checked_add(1)) // the one control stream
        .ok_or_else(|| {
            crate::config::ConfigError::Validation(format!(
                "data-plane stream budget overflows usize (app cap {app_stream_cap} + headroom {headroom} + 1 control stream) — reduce expected_visitors_per_client"
            ))
        })?;
    let window = streams.checked_mul(stream_credit).ok_or_else(|| {
        crate::config::ConfigError::Validation(format!(
            "data-plane receive window overflows usize ({streams} streams x {stream_credit} bytes credit) — reduce expected_visitors_per_client"
        ))
    })?;
    if window > MAX_DATA_PLANE_WINDOW {
        return Err(crate::config::ConfigError::Validation(format!(
            "data-plane receive window {window} bytes exceeds the operational ceiling {MAX_DATA_PLANE_WINDOW} bytes (reduce the expected_visitors_per_client knob)"
        )));
    }
    Ok((streams, window))
}

/// Build the yamux configuration for a data-plane connection from the
/// derived app caps, so the server and client adapters cannot drift
/// apart. Returns the config together with the stream count (the
/// server's outbound opener guard needs it as its transport cap).
///
/// The aggregate receive window is lifted while reconfiguring because
/// every yamux setter cross-checks it against the CURRENT stream count.
pub fn data_plane_yamux_config(
    app_stream_cap: usize,
    headroom: usize,
) -> Result<(yamux::Config, usize), crate::config::ConfigError> {
    let (streams, window) =
        data_plane_stream_budget(app_stream_cap, headroom, yamux::DEFAULT_CREDIT as usize)?;
    let mut config = yamux::Config::default();
    config.set_max_connection_receive_window(None);
    config.set_max_num_streams(streams);
    config.set_max_connection_receive_window(Some(window));
    Ok((config, streams))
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
    fn data_plane_budget_adds_headroom_and_control_stream() {
        let credit = 256 * 1024;
        // client shape: app cap 4×V with an equal headroom margin.
        let (streams, window) = data_plane_stream_budget(256, 256, credit).unwrap();
        assert_eq!(streams, 513); // 256 app + 256 headroom + 1 control
        assert_eq!(window, 513 * credit);
        // the yamux setter invariant holds by construction:
        // window >= streams × credit.
        assert!(window >= streams * credit);
        // server shape: app cap plus a small spare margin.
        let (streams, _) = data_plane_stream_budget(256, 2, credit).unwrap();
        assert_eq!(streams, 259);
    }

    #[test]
    fn data_plane_budget_rejects_unrepresentable_values() {
        let credit = 256 * 1024;
        // overflow in the stream count.
        assert!(data_plane_stream_budget(usize::MAX, 1, credit).is_err());
        // overflow in the window multiplication.
        assert!(data_plane_stream_budget(usize::MAX / credit, 0, credit).is_err());
        // above the operational ceiling.
        assert!(data_plane_stream_budget(MAX_DATA_PLANE_WINDOW / credit, 0, credit).is_err());
        // exactly at the ceiling is accepted.
        assert!(data_plane_stream_budget(MAX_DATA_PLANE_WINDOW / credit - 1, 0, credit).is_ok());
    }
}
