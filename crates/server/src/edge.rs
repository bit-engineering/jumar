//! The edge listeners (#62, #83): terminate the visitor's connection (TLS
//! for sni mode, raw TCP for passthrough), route it, and either hand it
//! to the control channel or forward it raw over the owning client's yamux
//! connection.
//!
//! Since #83 the edge never parses visitor HTTP: sni-mode listeners route
//! exclusively by the TLS SNI name under the (port, hostname) key (#66),
//! with strict refusal of unmatched SNI names at the handshake (#73).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

use jumar_common::control::frame;
use jumar_common::control::proto::StreamOpenV4;
use jumar_common::{is_valid_hostname, normalize_hostname, RouteKey};
use prost::Message as _;

use crate::edge_log::EdgeRejectReason;
use crate::http::{RESP_502, RESP_503};
use crate::state::{ClientDest, Dest, Shared};

/// The global edge permit a connection holds from accept (#147/#149/#169).
/// Decided once, at accept, from the listener's admission policy — each
/// connection holds exactly one permit, with a single post-auth handover
/// point in the control handler where the pre-auth permit is released
/// and the real control permit is secured.
pub enum EdgePermit {
    /// Acquired at accept on `data_capped` listeners; bounds every
    /// connection including pre-auth control handshakes (#147). Released
    /// only after the control permit is secured post-auth, or held for
    /// the whole stream lifetime on visitor routes.
    Data(OwnedSemaphorePermit),
    /// #169: pre-auth handshake-phase guards on `control_only` listeners
    /// — the per-IP handshake guard (listener knob
    /// `max_handshakes_per_ip`) plus the global handshake backstop permit
    /// (`limits.max_control_handshakes`). Both are released at the
    /// post-auth swap in the control handler, where the real control
    /// permit is acquired: unauthenticated peers hold only their own
    /// IP's handshake slots, never authenticated control slots.
    ControlHandshake {
        per_ip: crate::limits::ConnGuard,
        global: OwnedSemaphorePermit,
    },
}

/// Why a client stream could not be opened (#13).
#[derive(Debug)]
enum OpenError {
    /// Per-client concurrent stream limit reached.
    Limit,
    /// The owning connection is gone.
    Gone,
    /// #131: the stream open did not complete within the timeout — the
    /// client's yamux window is exhausted (e.g. a malicious client that
    /// stopped reading); visitor tasks must not park indefinitely.
    Timeout,
}

/// Open a request stream on a client connection. The returned permit must
/// be held for as long as the stream is in use (#13: bounds concurrent
/// streams per client connection). #131/#150: ONE `timeout` around send +
/// wait — the channel send itself can block when the driver is not
/// draining `out_rx`, and visitors must not park holding their permits
/// before the timeout even starts.
async fn open_stream(
    dest: &ClientDest,
    timeout: Duration,
) -> Result<(OwnedSemaphorePermit, Compat<yamux::Stream>), OpenError> {
    let permit = dest
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| OpenError::Limit)?;
    let (resp_tx, resp_rx) = oneshot::channel();
    let open = async {
        dest.open.send(resp_tx).await.map_err(|_| OpenError::Gone)?;
        match resp_rx.await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(_)) | Err(_) => Err(OpenError::Gone),
        }
    };
    match tokio::time::timeout(timeout, open).await {
        Ok(Ok(s)) => Ok((permit, s.compat())),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(OpenError::Timeout),
    }
}

/// #187: pipe until either side closes, the optional idle timeout fires,
/// or the owning control connection tears down. The watch value is
/// terminal and remains visible to late subscribers, so idle=0 cannot
/// park visitor tasks/permits after their owner disappears.
async fn pipe_with_owner_shutdown<A, B>(
    a: A,
    b: B,
    idle: Duration,
    shutdown: watch::Sender<bool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let closed = || {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "owning control connection closed (#187)",
        )
    };
    let mut rx = shutdown.subscribe();
    if *rx.borrow_and_update() {
        return Err(closed());
    }
    let pipe = jumar_common::pipe::pipe_with_idle_timeout(a, b, idle);
    tokio::pin!(pipe);
    loop {
        tokio::select! {
            biased;
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow_and_update() {
                    return Err(closed());
                }
            }
            result = &mut pipe => return result,
        }
    }
}

/// Stream-open frame (v4, #91): one protobuf StreamOpenV4 message framed
/// as u32 LE length + payload — the minimal data framing. Carries only
/// edge-side facts; `hostname` is None for port-based (passthrough) routes.
async fn send_open_frame(
    stream: &mut Compat<yamux::Stream>,
    port: u16,
    hostname: Option<&str>,
    peer: &str,
    tls_terminated: bool,
) -> std::io::Result<()> {
    let msg = StreamOpenV4 {
        port: port as u32,
        hostname: hostname.map(str::to_owned),
        peer: peer.to_owned(),
        tls_terminated,
    };
    let payload = msg.encode_to_vec();
    let mut buf = Vec::with_capacity(4 + payload.len());
    frame::encode_data_frame(&payload, &mut buf);
    stream.write_all(&buf).await
}

/// Look up a route destination under the routes lock (#66: exact key
/// match — no fallback, no any-port wildcard).
async fn lookup(shared: &Shared, key: &RouteKey) -> Option<Dest> {
    shared.routes.lock().await.get(key).map(|e| e.dest.clone())
}

/// Canonical visitor address string (#16: ::ffff:a.b.c.d → a.b.c.d).
fn peer_string(peer_addr: SocketAddr) -> String {
    SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string()
}

/// Write an edge error response and close gracefully (#83/#188). The edge
/// reads no visitor bytes on data routes, so the request may still be
/// unread — dropping immediately could turn the close into a TCP RST.
/// ONE deadline covers write, close_notify, and drain: a zero-window peer
/// must not park the visitor task and its permits in any of those phases.
async fn respond_and_close(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, resp: &[u8]) {
    respond_and_close_io(tls, resp, Duration::from_secs(2)).await;
}

async fn respond_and_close_io<W>(tls: &mut W, resp: &[u8], timeout: Duration)
where
    W: AsyncRead + AsyncWrite + Unpin,
{
    let response = async {
        let _ = tls.write_all(resp).await;
        let _ = tls.shutdown().await;
        let mut sink = [0u8; 1024];
        loop {
            match tls.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    let _ = tokio::time::timeout(timeout, response).await;
}

/// sni-mode listener (#62, #83): TLS terminated at the edge, routed by the
/// SNI name under the (port, hostname) key (#66) — the ONLY routing input;
/// the edge never parses visitor HTTP, so there is no Host-header confusion
/// and no header-parsing attack surface on data routes (#67).
///
/// Hosts the control channel when the lookup returns the preseeded control
/// route — which exists only on its configured port, so dispatch needs no
/// mode knowledge (#83). A covered SNI name without a route is closed after
/// the handshake; an SNI name matching no certificate zone never completes
/// the handshake at all (strict resolver, #73).
pub async fn handle_sni(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
    // #147/#149: the global edge permit, acquired at accept per the
    // listener's admission policy. Passed through to the control handler
    // (which releases a Data permit only post-auth) or held for the
    // whole stream lifetime on visitor routes.
    permit: EdgePermit,
) {
    let peer = peer_string(peer_addr);

    let sni = tls.get_ref().1.server_name().map(str::to_owned);
    let Some(sni) = sni else {
        shared
            .edge_log
            .record(EdgeRejectReason::MissingSni, peer_addr.ip());
        return;
    };
    let host = normalize_hostname(&sni);
    if !is_valid_hostname(&host) {
        shared
            .edge_log
            .record_with_detail(EdgeRejectReason::InvalidSni, peer_addr.ip(), &sni);
        return;
    }

    let key = RouteKey {
        port,
        hostname: Some(host.clone()),
    };
    match lookup(&shared, &key).await {
        None => {
            shared
                .edge_log
                .record_with_detail(EdgeRejectReason::NoRoute, peer_addr.ip(), &host);
        }
        Some(Dest::Control) => {
            // Reachable only on the control route's configured port (#83:
            // dispatch by SNI, not by Host header).
            // #147: NO permit release at dispatch — the permit moves into
            // handle_control, which releases a Data permit only after
            // auth succeeded and the control permit is secured, so
            // pre-auth handshakes stay globally bounded.
            crate::handle_control(tls, shared, peer_addr, permit).await;
        }
        Some(Dest::Client(dest)) => {
            // Visitor data connection: a Data permit stays held for the
            // whole stream lifetime. A ControlHandshake permit here means
            // a client route was registered on a control_only listener —
            // an operator misconfiguration; refuse it loudly rather than
            // letting visitors consume control slots.
            let _data_permit = match permit {
                EdgePermit::Data(p) => p,
                EdgePermit::ControlHandshake { .. } => {
                    shared.edge_log.record_with_detail(
                        EdgeRejectReason::ControlOnlyMisconfiguration,
                        peer_addr.ip(),
                        &host,
                    );
                    return;
                }
            };
            // #201: per-source stream budget within this client — one
            // address cannot fill the shared per-client pool and starve
            // the client's other routes. Held for the stream lifetime.
            let _ip_permit = match dest.ip_streams.acquire(peer_addr.ip()) {
                Some(p) => p,
                None => {
                    shared.edge_log.record_with_detail(
                        EdgeRejectReason::StreamLimitPerIp,
                        peer_addr.ip(),
                        &host,
                    );
                    respond_and_close(&mut tls, RESP_503).await;
                    return;
                }
            };
            let (_permit, mut stream) =
                match open_stream(&dest, shared.limits.liveness_timeout()).await {
                    Ok(s) => s,
                    Err(OpenError::Limit) => {
                        shared.edge_log.record_with_detail(
                            EdgeRejectReason::StreamLimit,
                            peer_addr.ip(),
                            &host,
                        );
                        respond_and_close(&mut tls, RESP_503).await;
                        return;
                    }
                    Err(OpenError::Gone) => {
                        shared.edge_log.record_with_detail(
                            EdgeRejectReason::OwnerGone,
                            peer_addr.ip(),
                            &host,
                        );
                        respond_and_close(&mut tls, RESP_502).await;
                        return;
                    }
                    Err(OpenError::Timeout) => {
                        // #131: the client's yamux window is exhausted — the
                        // open did not complete within the liveness timeout.
                        shared.edge_log.record_with_detail(
                            EdgeRejectReason::StreamOpenTimeout,
                            peer_addr.ip(),
                            &host,
                        );
                        respond_and_close(&mut tls, RESP_503).await;
                        return;
                    }
                };
            // tls_terminated: the edge terminated the visitor's TLS.
            if send_open_frame(&mut stream, port, Some(&host), &peer, true)
                .await
                .is_err()
            {
                shared.edge_log.record_with_detail(
                    EdgeRejectReason::SendOpenFrameFailed,
                    peer_addr.ip(),
                    &host,
                );
                return;
            }
            // Pipe raw from the first byte — the edge read nothing (#83).
            // Idle timeout (#22, default 300 s since #72; 0 opts out).
            let _ = pipe_with_owner_shutdown(
                &mut tls,
                &mut stream,
                shared.limits.stream_idle_timeout(),
                dest.visitor_shutdown.clone(),
            )
            .await;
        }
    }
}

/// passthrough-mode listener (#62): raw TCP, no TLS at the edge. Routed by
/// the (port, no hostname) key (#66); the visitor's bytes (typically a TLS
/// session terminated at the backend) pipe end-to-end.
pub async fn handle_passthrough(
    mut visitor: TcpStream,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
) {
    let peer = peer_string(peer_addr);
    let key = RouteKey {
        port,
        hostname: None,
    };

    let Some(Dest::Client(dest)) = lookup(&shared, &key).await else {
        shared
            .edge_log
            .record(EdgeRejectReason::NoRoute, peer_addr.ip());
        return;
    };
    // #201: per-source stream budget within this client (see the sni
    // path). Bare close on refusal — passthrough never writes HTTP (#157).
    let _ip_permit = match dest.ip_streams.acquire(peer_addr.ip()) {
        Some(p) => p,
        None => {
            shared
                .edge_log
                .record(EdgeRejectReason::StreamLimitPerIp, peer_addr.ip());
            return;
        }
    };
    let (_permit, mut stream) = match open_stream(&dest, shared.limits.liveness_timeout()).await {
        Ok(s) => s,
        // #157: bare close on the stream limit — passthrough never
        // interprets the visitor's protocol, so HTTP bytes must never be
        // written into a raw-TCP connection (an SMTP server would see
        // "HTTP/1.1 503…" instead of a 4xx, an SSH client protocol
        // garbage). This reverts the #137 choice (round-2 decision,
        // overridden in the round-3 review); the HTTP 503 remains on
        // the sni path where visitors actually speak HTTP.
        Err(OpenError::Limit) => {
            shared
                .edge_log
                .record(EdgeRejectReason::StreamLimit, peer_addr.ip());
            return;
        }
        Err(OpenError::Gone) => {
            shared
                .edge_log
                .record(EdgeRejectReason::StreamOpenFailed, peer_addr.ip());
            return;
        }
        Err(OpenError::Timeout) => {
            shared
                .edge_log
                .record(EdgeRejectReason::StreamOpenTimeout, peer_addr.ip());
            return;
        }
    };
    // tls_terminated: false — the visitor's TLS (if any) is end-to-end.
    if send_open_frame(&mut stream, port, None, &peer, false)
        .await
        .is_err()
    {
        shared
            .edge_log
            .record(EdgeRejectReason::SendOpenFrameFailed, peer_addr.ip());
        return;
    }
    let _ = pipe_with_owner_shutdown(
        &mut visitor,
        &mut stream,
        shared.limits.stream_idle_timeout(),
        dest.visitor_shutdown.clone(),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn open_stream_timeout_covers_the_channel_send() {
        // #150: with the driver not draining out_rx, the channel send
        // itself blocks once the bounded channel is full. The timeout
        // must cover the send too — previously only the recv was
        // bounded, so visitors parked holding permits indefinitely.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let (dummy_tx, _dummy_rx) = oneshot::channel();
        tx.send(dummy_tx).await.expect("fill the channel");
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(4)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: watch::channel(false).0,
        };
        let err = open_stream(&dest, Duration::from_millis(50))
            .await
            .expect_err("a blocked send must time out");
        assert!(
            matches!(err, OpenError::Timeout),
            "expected Timeout, got {err:?}"
        );
    }

    #[tokio::test]
    async fn open_stream_limit_is_reported_before_any_send() {
        // #13: no permit, no request — the limit is answered instantly.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(0)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: watch::channel(false).0,
        };
        let err = open_stream(&dest, Duration::from_millis(50))
            .await
            .expect_err("no permit must fail");
        assert!(matches!(err, OpenError::Limit), "got {err:?}");
    }

    #[tokio::test]
    async fn response_deadline_releases_permit_on_backpressure() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let (mut writer, _reader) = tokio::io::duplex(64);
        writer.write_all(&[0u8; 64]).await.unwrap(); // peer never reads

        let task = tokio::spawn(async move {
            let _permit = permit;
            respond_and_close_io(&mut writer, b"x", Duration::from_millis(50)).await;
        });
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("backpressured response must hit its deadline")
            .expect("response task joined");
        let _reacquired = semaphore
            .try_acquire()
            .expect("response task must release its permit");
    }

    #[tokio::test]
    async fn owner_shutdown_tears_down_idle_zero_pipe() {
        // Keep both peer ends open and silent: only owner cancellation may
        // finish this pipe (idle timeout explicitly disabled).
        let (_a_keep, a) = tokio::io::duplex(64);
        let (_b_keep, b) = tokio::io::duplex(64);
        let (shutdown, _rx) = watch::channel(false);
        let task = tokio::spawn(pipe_with_owner_shutdown(
            a,
            b,
            Duration::ZERO,
            shutdown.clone(),
        ));
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "idle pipe must still be parked");

        shutdown.send_replace(true);
        let err = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("owner shutdown must wake the idle-zero pipe")
            .expect("pipe task joined")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn late_subscriber_observes_terminal_shutdown() {
        let (_a_keep, a) = tokio::io::duplex(64);
        let (_b_keep, b) = tokio::io::duplex(64);
        let (shutdown, _rx) = watch::channel(false);
        shutdown.send_replace(true);
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            pipe_with_owner_shutdown(a, b, Duration::ZERO, shutdown),
        )
        .await
        .expect("late subscriber must not start a pipe")
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }
}
