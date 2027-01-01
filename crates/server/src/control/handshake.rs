//! The control-channel HTTP Upgrade handshake (PROTOCOL.md §3.1):
//! Bearer-token auth, version negotiation, 101 — then the v4 driver.
//! (The server overview lives in main.rs — one copy, not two.)

use jumar_common::logging::{info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

use crate::admission::PreAuthBudget;
use crate::edge_log::EdgeRejectReason;
use crate::http::header;
use crate::state::Shared;
use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::prefixed::PrefixedStream;
use jumar_common::CONTROL_PROTOCOL_V4;
use tokio_util::compat::TokioAsyncReadCompatExt;

// ---------------------------------------------------------------------------
// Control channel (v4, PROTOCOL.md §3)
//
// The HTTP Upgrade handshake carries ONLY transport auth (Bearer token)
// and version negotiation (option A1, PROTOCOL.md §3.1) — all pre-upgrade
// hardening (rate limits, 401/429, auth-failure throttling, header
// deadlines, the global connection cap) is unchanged. Identity moves into
// the Hello message on the control stream; routes arrive as desired-state
// RouteSnapshots. Registration happens at Hello-accept; duplicate owner
// keys go through probe-first arbitration (PROTOCOL.md §4.3), replacing v3's
// last-one-wins eviction and soft-drain.
// ---------------------------------------------------------------------------

/// One rejection path for the control handshake: aggregate-log the
/// reason and write the response DERIVED from it
/// (http::control_response) within the remaining pre-auth budget —
/// the response cannot drift from the logged reason. Reasons mapping
/// to None close without bytes.
async fn reject(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    shared: &Arc<Shared>,
    ip: std::net::IpAddr,
    reason: EdgeRejectReason,
    detail: Option<&str>,
    pre_auth_deadline: tokio::time::Instant,
) {
    match detail {
        Some(d) => shared.edge_log.record_with_detail(reason, ip, d),
        None => shared.edge_log.record(reason, ip),
    }
    if let Some(resp) = crate::http::control_response(reason) {
        let _ = crate::http::write_deadline(tls, resp, write_budget(pre_auth_deadline)).await;
    }
}

/// The remaining pre-auth budget for one handshake write, with a 1 s
/// floor. The writes share the ONE absolute deadline started at
/// accept — a peer cannot extend the phase by backpressuring a
/// rejection — but a small response that fits the kernel send buffer
/// still gets a minimal chance to reach the peer after the deadline
/// has passed.
fn write_budget(pre_auth_deadline: tokio::time::Instant) -> std::time::Duration {
    pre_auth_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(std::time::Duration::from_secs(1))
}

/// Why the control handshake ended before the upgrade. `reason` is
/// None for silent ends (the peer closed, or local misconfiguration)
/// that are not recorded as rejections.
struct Rejection {
    reason: Option<EdgeRejectReason>,
    detail: Option<String>,
}

impl Rejection {
    fn reject(reason: EdgeRejectReason) -> Self {
        Self {
            reason: Some(reason),
            detail: None,
        }
    }

    fn silent() -> Self {
        Self {
            reason: None,
            detail: None,
        }
    }
}

/// Read the handshake header block, enforce the per-IP rate limit,
/// negotiate the protocol version and authenticate the Bearer token.
/// Returns the principal plus the raw header buffer and its end
/// offset — the bytes pipelined past the terminator travel into the
/// yamux stream (see drive_upgraded_control). Every failure is a
/// [`Rejection`]; the caller has ONE reject call site.
async fn authenticate(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    shared: &Arc<Shared>,
    ip: std::net::IpAddr,
    pre_auth_deadline: tokio::time::Instant,
) -> Result<(crate::state::Principal, Vec<u8>, usize), Rejection> {
    // read the handshake header block here. Caps: one total deadline
    // (the REMAINING pre-auth budget), 64 KiB, 64 headers.
    let remaining = pre_auth_deadline.saturating_duration_since(tokio::time::Instant::now());
    let (buf, header_end) = match read_headers(tls, remaining, 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::Deadline) => {
            return Err(Rejection::reject(EdgeRejectReason::ControlHeaderDeadline))
        }
        Err(HeaderReadError::TooLarge) => {
            return Err(Rejection::reject(EdgeRejectReason::ControlHeaderTooLarge))
        }
        // the peer closed — nothing to answer.
        Err(HeaderReadError::Closed) => return Err(Rejection::silent()),
        // local misconfiguration (validation rejects
        // overflowing durations at startup) — fail closed.
        Err(HeaderReadError::InvalidTimeout) => return Err(Rejection::silent()),
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    {
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => {
                return Err(Rejection::reject(
                    EdgeRejectReason::ControlHeaderUnparseable,
                ));
            }
        }
    }
    let headers = &headers[..];

    // per-IP handshake rate limit, before any auth work.
    if !shared.control_rate.allow(ip) {
        return Err(Rejection::reject(EdgeRejectReason::ControlRateLimit));
    }

    // Protocol version negotiation: v4 only since 0.4.0 (flag day,
    // PROTOCOL.md §9) — pre-v4 clients get a clear 400 naming the version
    // the server speaks, not a cryptic handshake failure. The offered
    // value is NOT reflected (backpressure permit-hold + log-forging
    // vector); the log field is sanitized and capped.
    match header(headers, "upgrade") {
        Some(CONTROL_PROTOCOL_V4) => {}
        other => {
            return Err(Rejection {
                reason: Some(EdgeRejectReason::UnsupportedVersion),
                detail: Some(format!("{other:?}")),
            });
        }
    }

    // Authenticate: SHA-256(token) lookup into the principal table.
    // The principal — not the client label — is what ownership binds to.
    let principal = header(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .and_then(|t| shared.principals.get(&crate::config::token_key(t)).cloned());
    let Some(principal) = principal else {
        // count bad-token failures per source IP; over the threshold
        // the response changes from 401 to 429. Valid tokens are unaffected.
        if shared.auth_failures.record(ip) {
            return Err(Rejection::reject(EdgeRejectReason::AuthThrottled));
        }
        return Err(Rejection::reject(EdgeRejectReason::AuthFailed));
    };
    // Auth succeeded: reset the failure counter for this source IP.
    shared.auth_failures.reset(ip);
    Ok((principal, buf, header_end))
}

/// Handle a request to the reserved control address: authenticate via
/// Bearer token, negotiate jumar-control-v4, answer 101, then run the v4
/// control channel. Dispatched by SNI, so the handshake header
/// block is read here.
pub(crate) async fn handle_control(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    // ONE total deadline for the whole pre-auth handshake
    // phase (TLS + headers), started at accept — the header read below
    // gets only the REMAINING budget, so a slowloris drip cannot get
    // 2× the time by splitting across phases.
    pre_auth_deadline: tokio::time::Instant,
    // the connection's pre-auth budget, acquired at
    // accept in the admission module; the post-auth swap below moves it
    // to the authed budget — every permit/guard transition lives there.
    budget: PreAuthBudget,
) {
    // canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();
    let ip = peer_addr.ip();

    let (principal, buf, header_end) =
        match authenticate(&mut tls, &shared, ip, pre_auth_deadline).await {
            Ok(ok) => ok,
            Err(rejection) => {
                // the ONE reject call site for the whole handshake
                if let Some(reason) = rejection.reason {
                    reject(
                        &mut tls,
                        &shared,
                        ip,
                        reason,
                        rejection.detail.as_deref(),
                        pre_auth_deadline,
                    )
                    .await;
                }
                return;
            }
        };

    // the per-principal cap, the global control backstop and
    // the POST-AUTH SWAP all live in the admission module — the control
    // permit is secured FIRST, then the pre-auth permit is released, so
    // the connection never holds neither. Both rejections answer the same
    // 429; the specific reason is recorded inside crate::admission::authed.
    let authed = match budget.into_authed(&shared, &principal.id, ip) {
        Ok(authed) => authed,
        Err((_reject, budget)) => {
            // the specific reason (principal vs global cap) is recorded
            // inside admission; both answer the same 429. The returned
            // pre-auth budget stays alive ACROSS the write — a
            // backpressured peer keeps counting against the connection
            // and handshake caps until the response is done.
            let _ = crate::http::write_deadline(
                &mut tls,
                crate::http::RESP_429,
                write_budget(pre_auth_deadline),
            )
            .await;
            drop(budget);
            return;
        }
    };
    // 101: echo the negotiated version so the client can verify it.
    // Route results are not sent here — registration happens in the
    // control stream (PROTOCOL.md §3.1).
    let resp = crate::http::switching_protocols_response(CONTROL_PROTOCOL_V4);
    if !crate::http::write_deadline(&mut tls, resp.as_bytes(), write_budget(pre_auth_deadline))
        .await
    {
        return;
    }
    info!(
        "control {peer}: principal {} upgraded to {CONTROL_PROTOCOL_V4}",
        principal.id
    );

    drive_upgraded_control(
        tls,
        buf,
        header_end,
        shared,
        principal,
        peer,
        pre_auth_deadline,
        authed,
    )
    .await;
}

/// The post-upgrade data plane: yamux over the TLS stream, then the
/// v4 driver. The client opens exactly one stream — the control
/// stream; the server opens one stream per incoming visitor
/// connection.
#[allow(clippy::too_many_arguments)]
async fn drive_upgraded_control(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    buf: Vec<u8>,
    header_end: usize,
    shared: Arc<Shared>,
    principal: crate::state::Principal,
    peer: String,
    pre_auth_deadline: tokio::time::Instant,
    authed: crate::admission::AuthedBudget,
) {
    // a client may pipeline its first yamux bytes with the Upgrade
    // request; read_headers can consume them past the terminator, so they
    // are prepended to the stream yamux reads instead of being discarded
    // (the client already does the same for the 101 response).
    let io = PrefixedStream {
        prefix: std::io::Cursor::new(buf[header_end..].to_vec()),
        inner: tls,
    };
    // Yamux receive-side sizing aligned with the derived app caps
    // (data_plane_yamux_config): the stream cap is the per-client
    // data-stream cap plus an equal headroom margin (client-style) plus
    // the one client-opened control stream. Headroom alone does NOT
    // hold under write backpressure (upstream yamux reclaims dropped
    // handles only when no write frame is pending) — the outbound
    // opener's guard covers that case; see outbound.rs.
    let (yamux_config, streams) = match jumar_common::timing::data_plane_yamux_config(
        shared.limits.max_streams_per_client(),
        shared.limits.max_streams_per_client(), // headroom: one more app cap
    ) {
        Ok(pair) => pair,
        Err(e) => {
            // unreachable after startup validation — fail closed,
            // kept honest anyway.
            warn!("control {peer}: data-plane budget invalid: {e}");
            return;
        }
    };
    let conn = yamux::Connection::new(io.compat(), yamux_config, yamux::Mode::Server);
    // the accept-time deadline and the authed budget travel into the
    // driver: the control-stream-open wait and the Hello wait share the
    // deadline, and the budget is held for the whole driver lifetime.
    super::driver::drive_control_v4(
        conn,
        shared,
        principal,
        peer,
        pre_auth_deadline,
        authed,
        streams,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn write_budget_floors_at_one_second_after_the_deadline() {
        // a peer that consumed the whole pre-auth budget still gets
        // the minimal floor for a small response — never zero, never
        // a fresh full timeout.
        let past = tokio::time::Instant::now() - Duration::from_secs(30);
        assert_eq!(write_budget(past), Duration::from_secs(1));
    }

    #[test]
    fn write_budget_is_the_remaining_budget_before_the_deadline() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let budget = write_budget(deadline);
        assert!(budget > Duration::from_secs(8) && budget <= Duration::from_secs(10));
    }
}
