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

use crate::admission::{self, AcceptBudget, VisitorBudget};
use crate::edge_log::EdgeRejectReason;
use crate::http::{RESP_502, RESP_503};
use crate::state::{ClientDest, Dest, Shared};

// Permit/guard types and ALL acquisition live in the admission module
// (#176 step 1); this file keeps routing, stream establishment and pipes.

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
    ip: std::net::IpAddr,
    host: Option<&str>,
    shared: &Arc<Shared>,
    timeout: Duration,
) -> Result<(OwnedSemaphorePermit, Compat<yamux::Stream>), OpenError> {
    // #176 step 1: permit acquisition lives in the admission module.
    // #271: stream_permit records its own rejection like its siblings.
    let permit = admission::stream_permit(dest, ip, host, shared).map_err(|_| OpenError::Limit)?;
    let (resp_tx, resp_rx) = oneshot::channel();
    let open = async {
        dest.open.send(resp_tx).await.map_err(|_| OpenError::Gone)?;
        match resp_rx.await {
            Ok(Some(s)) => Ok(s),
            Ok(None) | Err(_) => Err(OpenError::Gone),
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
async fn send_open_frame<S>(
    stream: &mut S,
    port: u16,
    hostname: Option<&str>,
    peer: &str,
    tls_terminated: bool,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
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

/// #255: bound the open-frame write with the same liveness budget as the
/// stream open — a backpressured client (yamux window full, peer not
/// reading) must not park the visitor task holding its permits indefinitely
/// before the pipe (and its idle timeout) is ever reached.
async fn send_open_frame_bounded<S>(
    stream: &mut S,
    port: u16,
    hostname: Option<&str>,
    peer: &str,
    tls_terminated: bool,
    timeout: Duration,
) -> Result<(), EdgeRejectReason>
where
    S: AsyncWrite + Unpin,
{
    match tokio::time::timeout(
        timeout,
        send_open_frame(stream, port, hostname, peer, tls_terminated),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(EdgeRejectReason::SendOpenFrameFailed),
        Err(_) => Err(EdgeRejectReason::StreamOpenTimeout),
    }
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

/// Visitor-transport facts for [`dispatch`] (#247): sni (TLS terminated
/// at the edge, SNI host known, HTTP error responses allowed) versus
/// passthrough (raw TCP, no host, bare close only — #157).
#[derive(Clone, Copy)]
struct VisitorTransport<'a> {
    host: Option<&'a str>,
    tls_terminated: bool,
}

/// HTTP response for the sni path (#271): one mapping on the shared
/// EdgeRejectReason enum instead of the deleted duplicate DispatchReject
/// enum (which had drifted from the logged reasons). Passthrough never
/// writes bytes into the visitor's raw TCP connection (#157).
fn http_response(reason: EdgeRejectReason) -> Option<&'static [u8]> {
    match reason {
        EdgeRejectReason::StreamLimitPerIp
        | EdgeRejectReason::StreamLimit
        | EdgeRejectReason::StreamOpenTimeout => Some(RESP_503),
        EdgeRejectReason::OwnerGone => Some(RESP_502),
        _ => None,
    }
}

/// Forward one visitor to its client's backend (#247): the shared
/// implementation of the sni and passthrough data paths — per-source
/// stream budget, stream open, open frame, then the pipe. Rejections
/// are aggregate-logged here (with the SNI host when known); the caller
/// only decides how to respond (HTTP status on sni, bare close on
/// passthrough). The visitor budget must already be constructed
/// (AcceptBudget::into_visitor) by the caller.
async fn dispatch<S>(
    io: &mut S,
    dest: &ClientDest,
    shared: &Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
    transport: VisitorTransport<'_>,
    visitor: VisitorBudget,
) -> Result<(), EdgeRejectReason>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host = transport.host;
    let ip = peer_addr.ip();
    // #201: per-source stream budget within this client — one address
    // cannot fill the shared per-client pool and starve the client's
    // other routes. Held for the stream lifetime.
    let ip_permit = admission::ip_stream_permit(dest, ip, host, shared)
        .map_err(|_| EdgeRejectReason::StreamLimitPerIp)?;
    let (stream_permit, mut stream) =
        open_stream(dest, ip, host, shared, shared.limits.liveness_timeout())
            .await
            .map_err(|e| match e {
                // #271: Limit is recorded inside admission::stream_permit
                // like its siblings — no double record here.
                OpenError::Limit => EdgeRejectReason::StreamLimit,
                OpenError::Gone => {
                    shared
                        .edge_log
                        .record_opt(EdgeRejectReason::OwnerGone, ip, host);
                    EdgeRejectReason::OwnerGone
                }
                OpenError::Timeout => {
                    // #131: the client's yamux window is exhausted — the
                    // open did not complete within the liveness timeout.
                    shared
                        .edge_log
                        .record_opt(EdgeRejectReason::StreamOpenTimeout, ip, host);
                    EdgeRejectReason::StreamOpenTimeout
                }
            })?;
    // #255: the open-frame write itself can block on a backpressured client
    // (yamux window full, peer not reading) — bounded with the same liveness
    // budget as the open, so visitor tasks never park holding their permits.
    if let Err(reason) = send_open_frame_bounded(
        &mut stream,
        port,
        host,
        &peer_string(peer_addr),
        transport.tls_terminated,
        shared.limits.liveness_timeout(),
    )
    .await
    {
        // #271: the bounded write returns the shared reason directly.
        shared.edge_log.record_opt(reason, ip, host);
        return Err(reason);
    }
    // #176/#242: the streaming budget holds visitor + ip-stream + stream
    // permits across the pipe.
    let _stream = visitor.into_streaming(ip_permit, stream_permit);
    // Pipe raw from the first byte — the edge read nothing (#83).
    // Idle timeout (#22, default 300 s since #72; 0 opts out).
    let _ = pipe_with_owner_shutdown(
        io,
        &mut stream,
        shared.limits.stream_idle_timeout(),
        dest.visitor_shutdown.clone(),
    )
    .await;
    Ok(())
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
    // #176 step 4: the ONE total pre-auth deadline (TLS + headers),
    // started at accept; forwarded to handle_control on the control
    // dispatch. Visitor routes never read headers, so it is unused on
    // the visitor path.
    pre_auth_deadline: tokio::time::Instant,
    // #176 step 1/#242: the connection's accept budget from the
    // admission module.
    budget: AcceptBudget,
) {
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
            // #176 step 3/#242: NO permit release at dispatch — the
            // budget moves into handle_control (pre-auth), which releases
            // the handshake guards only after auth succeeded and the
            // control permit is secured, so pre-auth handshakes stay
            // globally bounded. Control never touches the data cap.
            crate::control::handshake::handle_control(
                tls,
                shared,
                peer_addr,
                pre_auth_deadline,
                budget.into_pre_auth(),
            )
            .await;
        }
        Some(Dest::Client(dest)) => {
            // #176 step 1/3: visitor phase construction lives in
            // admission — the control_only misconfiguration check and
            // the post-SNI swap of the handshake guards for the data
            // permit (#130: a data-cap flood can no longer drop client
            // reconnects).
            let Ok(visitor) = budget.into_visitor(&shared, peer_addr.ip(), Some(&host)) else {
                return;
            };
            // #247: one dispatch implementation for both visitor
            // transports; only the rejection response differs. tls_
            // terminated: the edge terminated the visitor's TLS.
            if let Err(reject) = dispatch(
                &mut tls,
                &dest,
                &shared,
                peer_addr,
                port,
                VisitorTransport {
                    host: Some(&host),
                    tls_terminated: true,
                },
                visitor,
            )
            .await
            {
                if let Some(resp) = http_response(reject) {
                    respond_and_close(&mut tls, resp).await;
                }
            }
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
    // #176 step 1/#242: the visitor budget from the admission module
    // (constructed by the accept loop, which never dispatches
    // passthrough to the control route).
    budget: VisitorBudget,
) {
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
    // #247: shared dispatch with the sni path. Bare close on any
    // rejection — passthrough never interprets the visitor's protocol,
    // so HTTP bytes must never be written into a raw-TCP connection
    // (#157: an SMTP server would see "HTTP/1.1 503…" instead of a 4xx,
    // an SSH client protocol garbage). tls_terminated: false — the
    // visitor's TLS (if any) is end-to-end.
    let _ = dispatch(
        &mut visitor,
        &dest,
        &shared,
        peer_addr,
        port,
        VisitorTransport {
            host: None,
            tls_terminated: false,
        },
        budget,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    /// Minimal Shared for the open_stream tests (#271): stream_permit
    /// records rejections through shared.edge_log, so the tests need the
    /// full struct (mirrors the driver tests' test_shared).
    fn test_shared() -> Arc<Shared> {
        let limits = crate::config::LimitsConfig::default();
        let control_cfg = jumar_common::control::machine::Config {
            liveness_timeout: limits.liveness_timeout(),
            ..jumar_common::control::machine::Config::default()
        };
        Arc::new(Shared {
            routes: tokio::sync::Mutex::new(std::collections::HashMap::<
                RouteKey,
                crate::state::RouteEntry,
            >::new()),
            principals: std::collections::HashMap::new(),
            listener_modes: std::collections::HashMap::new(),
            control_only_ports: std::collections::HashSet::new(),
            conns: tokio::sync::Mutex::new(std::collections::HashMap::<
                Arc<crate::state::Owner>,
                crate::state::ConnEntry,
            >::new()),
            generations: tokio::sync::Mutex::new(std::collections::HashMap::<
                Arc<crate::state::Owner>,
                u64,
            >::new()),
            arbiter: crate::arbiter::Arbiter::spawn(&control_cfg),
            next_conn_id: std::sync::atomic::AtomicU64::new(1),
            control_semaphore: Arc::new(tokio::sync::Semaphore::new(
                limits.max_control_connections(),
            )),
            data_semaphore: Arc::new(tokio::sync::Semaphore::new(limits.max_data_connections())),
            handshake_semaphore: Arc::new(tokio::sync::Semaphore::new(
                limits.max_control_handshakes(),
            )),
            principal_conns: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            edge_log: Arc::new(crate::edge_log::EdgeLog::default()),
            limits: limits.clone(),
            conn_limiter: Arc::new(crate::limits::ConnLimiter::new(
                limits.max_connections_per_ip(),
            )),
            handshake_limiter: Arc::new(crate::limits::ConnLimiter::new(
                limits.max_handshakes_per_ip(),
            )),
            conn_rate: crate::limits::RateLimiter::new(limits.conn_rate_per_sec as f64),
            control_rate: crate::limits::RateLimiter::new(
                limits.control_rate_per_min as f64 / 60.0,
            ),
            auth_failures: crate::limits::FailureTracker::new(
                crate::config::AUTH_FAIL_THRESHOLD,
                Duration::from_secs(crate::config::AUTH_FAIL_WINDOW_SECS),
            ),
        })
    }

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
        let shared = test_shared();
        let err = open_stream(
            &dest,
            "203.0.113.7".parse().unwrap(),
            Some("app.example.com"),
            &shared,
            Duration::from_millis(50),
        )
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
        // #271: the rejection is recorded inside admission::stream_permit.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(0)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: watch::channel(false).0,
        };
        let shared = test_shared();
        let err = open_stream(
            &dest,
            "203.0.113.7".parse().unwrap(),
            Some("app.example.com"),
            &shared,
            Duration::from_millis(50),
        )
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

    #[tokio::test]
    async fn open_frame_write_deadline_releases_permits_on_backpressure() {
        // #255: a backpressured client (peer never reads, buffer full) must
        // not park the visitor task holding its permits — the open-frame
        // write hits the liveness budget and the permits come back.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let (mut writer, _reader) = tokio::io::duplex(64);
        writer.write_all(&[0u8; 64]).await.unwrap(); // peer never reads

        let task = tokio::spawn(async move {
            let _permit = permit;
            let err = send_open_frame_bounded(
                &mut writer,
                443,
                Some("app.example.com"),
                "203.0.113.7:1234",
                true,
                Duration::from_millis(50),
            )
            .await;
            assert!(
                matches!(err, Err(EdgeRejectReason::StreamOpenTimeout)),
                "expected StreamOpenTimeout, got {err:?}"
            );
        });
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("backpressured open-frame write must hit its deadline")
            .expect("visitor task joined");
        let _reacquired = semaphore
            .try_acquire()
            .expect("visitor task must release its permit");
    }

    #[tokio::test]
    async fn open_frame_write_succeeds_within_budget() {
        // Happy path through the bounded wrapper: a writable stream passes.
        let (mut writer, _reader) = tokio::io::duplex(1024);
        let res = send_open_frame_bounded(
            &mut writer,
            443,
            Some("app.example.com"),
            "203.0.113.7:1234",
            true,
            Duration::from_millis(500),
        )
        .await;
        assert!(res.is_ok(), "expected Ok, got {res:?}");
    }
}
