//! The per-listener accept loop: connection limits before any protocol
//! work, then dispatch by listener mode (#62/#176).

//! jumar server — edge component.
//!
//! Terminates TLS on the configured sni-mode listeners (one or more
//! wildcard certificates, selected by SNI; unmatched SNI names are refused
//! at the handshake, #73/#83). Listeners route exclusively by the SNI name
//! under the (port, optional hostname) key (#66) — the edge never parses
//! visitor HTTP (#83). The reserved `control` address dispatches to the
//! v4 control channel (HTTP Upgrade with Bearer auth + version negotiation
//! only; identity and routes move into the protobuf control stream, #91)
//! on its configured port; passthrough listeners pipe raw TCP end-to-end.

use jumar_common::logging::warn;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

use crate::config::{AdmissionPolicy, ListenerMode};
use crate::edge_log::EdgeRejectReason;
use crate::state::Shared;
use crate::tls::SniRecorder;

/// #87: delay before retrying a failed accept — 10 ms, doubling with each
/// consecutive failure up to a 1 s cap, so a persistent error (EMFILE: fd
/// exhaustion) cannot spin the loop at 100% CPU and flood the logs.
/// Reset by the next successful accept.
fn accept_retry_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(7);
    Duration::from_millis(10u64 << shift).min(Duration::from_secs(1))
}

/// Accept loop for one configured listener (#62). Applies the per-IP
/// connection limits before any protocol work, then dispatches by mode.
/// The pre-dispatch budget (per-IP conn guard + handshake-phase guards)
/// is acquired once at accept in the admission module (#176 step 3); the
/// data permit is taken only at visitor dispatch, post-SNI.
pub(crate) async fn accept_loop(
    listener: TcpListener,
    mode: ListenerMode,
    port: u16,
    admission: AdmissionPolicy,
    shared: Arc<Shared>,
    tls_config: Arc<rustls::ServerConfig>,
) {
    let mut accept_errors = 0u32;
    // #97: with several listeners configured (#62), the failing one must
    // be identifiable in the accept-failed warning below.
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                accept_errors = 0;
                let ip = peer_addr.ip();
                // #3: connection-rate limit per source IP — before TLS, the
                // most expensive part. Excess connections are dropped.
                // (Stateless check; ALL permit/guard acquisition lives in
                // the admission module, #176 step 1.)
                if !shared.conn_rate.allow(ip) {
                    shared.edge_log.record(EdgeRejectReason::ConnectionRate, ip);
                    continue;
                }
                // #125/#169/#176 step 3/4: the pre-dispatch budget — per-IP
                // conn guard plus handshake-phase guards (derived caps) —
                // acquired in ONE place; the data permit follows only at
                // visitor dispatch (post-SNI), the control permit only
                // post-auth.
                let Ok(budget) = crate::admission::accept(&shared, ip, admission) else {
                    continue;
                };
                // TCP keepalive so silently dead control/data connections
                // are noticed (issue #8). Best effort.
                let keepalive = socket2::TcpKeepalive::new()
                    .with_time(jumar_common::timing::TCP_KEEPALIVE_TIME)
                    .with_interval(jumar_common::timing::TCP_KEEPALIVE_INTERVAL);
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let tls_config = tls_config.clone();
                let shared = shared.clone();
                // #176 step 4: ONE total deadline for the whole pre-auth
                // handshake phase (TLS + headers) — started NOW, at
                // accept, so the phases cannot each get the full budget.
                let pre_auth_deadline =
                    tokio::time::Instant::now() + shared.limits.handshake_timeout();
                tokio::spawn(async move {
                    if mode == ListenerMode::Passthrough {
                        // Passthrough never dispatches to the control route
                        // (the control key carries a hostname). The accept
                        // budget moves into the visitor phase, which swaps
                        // the handshake guards for the data permit; a
                        // control_only policy here means control_only on a
                        // passthrough listener — config validation rejects
                        // it, the admission module defends anyway (#169).
                        match budget.into_visitor(&shared, ip, None) {
                            Ok(visitor) => {
                                crate::edge::handle_passthrough(
                                    stream, shared, peer_addr, port, visitor,
                                )
                                .await
                            }
                            Err(_) => return,
                        }
                        return;
                    }
                    // Per-connection acceptor: clone the shared config and
                    // wrap the cert resolver so the requested SNI is recorded
                    // for the bounded aggregate failure summary below
                    // (normalized hostname; see SniRecorder in tls.rs).
                    let (recorder, sni_log) = SniRecorder::new(tls_config.cert_resolver.clone());
                    let mut conn_config = (*tls_config).clone();
                    conn_config.cert_resolver = Arc::new(recorder);
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(conn_config));
                    // #13/#176 step 4: the TLS handshake gets the pre-auth
                    // deadline (shared with the header read below).
                    let tls =
                        match tokio::time::timeout_at(pre_auth_deadline, acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(tls)) => tls,
                            Ok(Err(_e)) => {
                                shared.edge_log.record_with_detail(
                                    EdgeRejectReason::TlsHandshakeFailed,
                                    ip,
                                    &sni_log.get().to_string(),
                                );
                                return;
                            }
                            Err(_) => {
                                shared.edge_log.record_with_detail(
                                    EdgeRejectReason::TlsHandshakeTimeout,
                                    ip,
                                    &sni_log.get().to_string(),
                                );
                                return;
                            }
                        };
                    // #83: single TLS-terminating mode — SNI routing, no
                    // visitor HTTP parsing on data routes.
                    // #176 step 3/4/#242: the accept budget moves into
                    // handle_sni together with the pre-auth deadline,
                    // which passes both to handle_control on the control
                    // dispatch (pre-auth; the handshake guards are
                    // released only post-auth) or into the visitor budget
                    // on visitor routes (data permit swap, post-SNI).
                    crate::edge::handle_sni(
                        tls,
                        shared,
                        peer_addr,
                        port,
                        pre_auth_deadline,
                        budget,
                    )
                    .await;
                });
            }
            Err(e) => {
                // #87: backoff instead of an instant retry (see
                // accept_retry_delay); transient errors cost one small
                // sleep, persistent ones back off to the cap.
                accept_errors = accept_errors.saturating_add(1);
                let delay = accept_retry_delay(accept_errors);
                warn!("accept on {local} failed: {e}; retrying in {delay:?}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_retry_delay_starts_small_and_doubles() {
        assert_eq!(accept_retry_delay(1), Duration::from_millis(10));
        assert_eq!(accept_retry_delay(2), Duration::from_millis(20));
        assert_eq!(accept_retry_delay(3), Duration::from_millis(40));
    }

    #[test]
    fn accept_retry_delay_caps_at_one_second() {
        assert_eq!(accept_retry_delay(7), Duration::from_millis(640));
        assert_eq!(accept_retry_delay(8), Duration::from_secs(1));
        assert_eq!(accept_retry_delay(100), Duration::from_secs(1));
        // No overflow panic on absurd counts.
        assert_eq!(accept_retry_delay(u32::MAX), Duration::from_secs(1));
    }

    #[test]
    fn accept_retry_delay_handles_zero() {
        // Defensive: never called with 0, but must not panic or underflow.
        assert_eq!(accept_retry_delay(0), Duration::from_millis(10));
    }
}
