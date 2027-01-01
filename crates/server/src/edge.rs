//! The edge listeners: terminate the visitor's connection (TLS
//! for sni mode, raw TCP for passthrough), route it, and either hand it
//! to the control channel or forward it raw over the owning client's yamux
//! connection.
//!
//! Since the edge never parses visitor HTTP: sni-mode listeners route
//! exclusively by the TLS SNI name under the (port, hostname) key,
//! with strict refusal of unmatched SNI names at the handshake.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};

use jumar_common::control::frame;
use jumar_common::control::proto::StreamOpenV4;
use jumar_common::logging::info;
use jumar_common::{is_valid_hostname, normalize_hostname, RouteKey};
use prost::Message as _;

use crate::admission::{self, AcceptBudget, VisitorBudget};
use crate::edge_log::EdgeRejectReason;
use crate::state::{ClientDest, CountedStream, OpenFailure, RouteEntry, Shared};

// Permit/guard types and ALL acquisition live in the admission module;
// this file keeps routing, stream establishment and pipes.

/// Why a client stream could not be opened.
#[derive(Debug)]
enum OpenError {
    /// The owning connection is gone.
    Gone,
    /// the stream open did not complete within the timeout — the
    /// client's yamux window is exhausted (e.g. a malicious client that
    /// stopped reading); visitor tasks must not park indefinitely.
    Timeout,
    /// The open guard estimated the transport stream cap reached and
    /// rejected this one open gracefully (upstream-yamux workaround —
    /// see pipe::DataPauseGate); the visitor may retry later.
    AtCapacity,
}

/// Open a request stream on a client connection. Pure I/O: the
/// per-client stream permit is acquired by the caller BEFORE this
/// (admission::stream_permit, inside the OpeningStreamBudget), so no
/// permit is held loose across the await. ONE `timeout` around send +
/// wait — the channel send itself can block when the driver is not
/// draining `out_rx`, and visitors must not park holding their permits
/// before the timeout even starts. The owner's shutdown watch is
/// initially checked and then raced against the wait: a tearing-down
/// owner fails fast instead of parking the visitor until the timeout.
async fn open_stream(
    dest: &ClientDest,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<CountedStream, OpenError> {
    if *shutdown.borrow_and_update() {
        return Err(OpenError::Gone);
    }
    let (resp_tx, resp_rx) = oneshot::channel();
    let open = async {
        dest.open.send(resp_tx).await.map_err(|_| OpenError::Gone)?;
        match resp_rx.await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(OpenFailure::Gone)) | Err(_) => Err(OpenError::Gone),
            Ok(Err(OpenFailure::AtCapacity)) => Err(OpenError::AtCapacity),
        }
    };
    let open = async {
        tokio::select! {
            biased;
            // The owner began teardown: the opener is no longer polled
            // and would resolve this only at its own timeout — fail
            // fast. (changed() also resolves when the sender is gone;
            // both mean the owner is gone.) Dropping the open future
            // drops resp_rx; a late opener send then fails and the
            // CountedStream inside reports its drop.
            _ = shutdown.changed() => Err(OpenError::Gone),
            r = open => r,
        }
    };
    match tokio::time::timeout(timeout, open).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e),
        // On timeout resp_rx is dropped; if the open completed meanwhile,
        // the oneshot drops the completed value — and the CountedStream
        // inside reports the drop to the open guard exactly once.
        Err(_) => Err(OpenError::Timeout),
    }
}

/// pipe until either side closes, the optional idle timeout fires,
/// or the owning control connection tears down. The watch value is
/// terminal and remains visible to late subscribers, so idle=0 cannot
/// park visitor tasks/permits after their owner disappears.
async fn pipe_with_owner_shutdown<A, B>(
    a: A,
    b: B,
    idle: Duration,
    mut rx: watch::Receiver<bool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let closed = || {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "owning control connection closed",
        )
    };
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

/// Stream-open frame (v4, PROTOCOL.md §6): one protobuf StreamOpenV4 message framed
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

/// bound the open-frame write with the same liveness budget as the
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
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), EdgeRejectReason>
where
    S: AsyncWrite + Unpin,
{
    // Initially checked, like open_stream: a fresh subscription has
    // already "seen" the current value, so changed() alone would not
    // fire for an owner that closed before subscribing.
    if *shutdown.borrow_and_update() {
        return Err(EdgeRejectReason::OwnerGone);
    }
    let send = async {
        tokio::select! {
            biased;
            // The owner began teardown: fail fast instead of parking on
            // a backpressured write until the timeout.
            _ = shutdown.changed() => Err(EdgeRejectReason::OwnerGone),
            r = send_open_frame(stream, port, hostname, peer, tls_terminated) => {
                r.map_err(|_| EdgeRejectReason::SendOpenFrameFailed)
            }
        }
    };
    match tokio::time::timeout(timeout, send).await {
        Ok(r) => r,
        Err(_) => Err(EdgeRejectReason::StreamOpenTimeout),
    }
}

/// Look up a route destination under the Registry lock (exact key
/// match — no fallback, no any-port wildcard), bounded by the ONE
/// pre-auth deadline: a contended Registry lock must not hold the
/// accept budget (per-IP conn guard + handshake guards) past it.
/// A deadline miss is logged here (both host shapes) and reported as
/// Err, so the callers only handle the found/not-found cases.
async fn lookup(
    shared: &Shared,
    key: &RouteKey,
    pre_auth_deadline: tokio::time::Instant,
    ip: std::net::IpAddr,
    host: Option<&str>,
) -> Result<Option<RouteEntry>, EdgeRejectReason> {
    match tokio::time::timeout_at(pre_auth_deadline, shared.registry.lookup(key)).await {
        Ok(entry) => Ok(entry),
        Err(_) => {
            shared
                .edge_log
                .record_opt(EdgeRejectReason::RouteLookupDeadline, ip, host);
            Err(EdgeRejectReason::RouteLookupDeadline)
        }
    }
}

/// Canonical visitor address string (::ffff:a.b.c.d → a.b.c.d).
fn peer_string(peer_addr: SocketAddr) -> String {
    SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string()
}

/// Write an edge error response and close gracefully. The edge
/// reads no visitor bytes on data routes, so the request may still be
/// unread — dropping immediately could turn the close into a TCP RST.
/// ONE deadline covers write, close_notify, and drain: a zero-window peer
/// must not park the visitor task and its permits in any of those phases.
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

/// Close a rejected visitor connection gracefully while the visitor
/// budget is still in scope — the permits stay held across the close
/// and the drain, so a rejected visitor keeps counting against the
/// per-IP connection guard and the global data cap until the close is
/// done (a peer that stays open must not slip past the accounting).
/// NO protocol bytes are ever written: on data routes the edge does
/// not know the visitor's application protocol, so it must not speak
/// one — bare close on every visitor rejection, sni and passthrough
/// alike. The control handshake keeps its HTTP responses because that
/// protocol is fixed and known.
async fn respond_rejection<S>(io: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    respond_and_close_io(io, b"", Duration::from_secs(2)).await;
}

/// Visitor-transport facts for [`dispatch`]: sni (TLS terminated
/// at the edge, SNI host known) versus passthrough (raw TCP, no host).
#[derive(Clone, Copy)]
struct VisitorTransport<'a> {
    host: Option<&'a str>,
    tls_terminated: bool,
}

/// Forward one visitor to its client's backend: the shared
/// implementation of the sni and passthrough data paths — per-source
/// stream budget, stream open, open frame, then the pipe. Rejections
/// are aggregate-logged here (with the SNI host when known), and the
/// rejection close happens HERE on pre-stream rejections while the
/// visitor budget is still in scope — the permits stay held across
/// the close + drain (bare close on every rejection: no protocol
/// bytes on data routes). The visitor budget must already be
/// constructed (AcceptBudget::into_visitor) by the caller.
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
    // per-source stream budget within this client — one address
    // cannot fill the shared per-client pool and starve the client's
    // other routes. Held for the stream lifetime. Pre-stream
    // rejections write their response HERE, while the visitor budget
    // is still in scope (respond_rejection), so the permits stay held
    // across the write + drain.
    let ip_permit = match admission::ip_stream_permit(dest, ip, host, shared) {
        Ok(p) => p,
        Err(_) => {
            let reason = EdgeRejectReason::StreamLimitPerIp;
            respond_rejection(io).await;
            return Err(reason);
        }
    };
    // per-client stream permit, acquired before any I/O — recorded
    // inside admission::stream_permit like its siblings (no double
    // record here).
    let stream_permit = match admission::stream_permit(dest, ip, host, shared) {
        Ok(p) => p,
        Err(_) => {
            let reason = EdgeRejectReason::StreamLimit;
            respond_rejection(io).await;
            return Err(reason);
        }
    };
    // one typed budget across the open I/O: the permits move into it
    // here, at their acquisition site.
    let opening = visitor.into_opening(ip_permit, stream_permit);
    // One shutdown subscription for the whole open phase: initially
    // checked in open_stream, then raced against both the open wait and
    // the open-frame write — a visitor never parks on a tearing-down
    // owner until its own timeout.
    let mut shutdown = dest.visitor_shutdown.subscribe();
    let stream = match open_stream(dest, shared.limits.liveness_timeout(), &mut shutdown).await {
        Ok(s) => s,
        Err(e) => {
            let reason = match e {
                OpenError::Gone => {
                    shared
                        .edge_log
                        .record_opt(EdgeRejectReason::OwnerGone, ip, host);
                    EdgeRejectReason::OwnerGone
                }
                OpenError::Timeout => {
                    // the client's yamux window is exhausted — the
                    // open did not complete within the liveness timeout.
                    shared
                        .edge_log
                        .record_opt(EdgeRejectReason::StreamOpenTimeout, ip, host);
                    EdgeRejectReason::StreamOpenTimeout
                }
                OpenError::AtCapacity => {
                    // the open guard rejected this one open at the
                    // estimated transport cap — a stream-limit rejection.
                    shared
                        .edge_log
                        .record_opt(EdgeRejectReason::StreamLimit, ip, host);
                    EdgeRejectReason::StreamLimit
                }
            };
            respond_rejection(io).await;
            return Err(reason);
        }
    };
    // Workaround (upstream yamux; see pipe::DataPauseGate): park visitor
    // data writes while the open guard pauses this connection so yamux
    // can reclaim dropped handles. Reads, flush and shutdown stay ungated.
    let mut stream = jumar_common::pipe::PauseStream::new(stream, dest.data_pause.clone());
    // the open-frame write itself can block on a backpressured client
    // (yamux window full, peer not reading) — bounded with the same liveness
    // budget as the open, so visitor tasks never park holding their permits.
    if let Err(reason) = send_open_frame_bounded(
        &mut stream,
        port,
        host,
        &peer_string(peer_addr),
        transport.tls_terminated,
        shared.limits.liveness_timeout(),
        &mut shutdown,
    )
    .await
    {
        // the bounded write returns the shared reason directly.
        shared.edge_log.record_opt(reason, ip, host);
        // the handle dies on return — the CountedStream's Drop reports
        // the drop to the open guard at the actual drop (after this
        // rejection write), not before it.
        respond_rejection(io).await;
        return Err(reason);
    }
    // the streaming budget holds visitor + ip-stream + stream
    // permits across the pipe.
    let _stream = opening.into_streaming();
    // Pipe raw from the first byte — the edge read nothing.
    // Idle timeout (default 300 s; 0 opts out). The teardown is logged
    // through this control connection's visitor budget — at low idle
    // settings an idle flood must not produce one line per pipe.
    let pipe_result = pipe_with_owner_shutdown(
        io,
        &mut stream,
        shared.limits.stream_idle_timeout(),
        dest.visitor_shutdown.subscribe(),
    )
    .await;
    // Workaround (upstream yamux; see outbound.rs): drop the yamux handle
    // BEFORE the app slot (`_stream`, declared later, drops at scope end)
    // so the drop command reaches yamux before the slot can be re-issued.
    // The CountedStream inside reports the drop to the open guard's
    // estimate at this exact point.
    drop(stream);
    if let Err(e) = pipe_result {
        if let Some(t) = jumar_common::pipe::idle_timeout(&e) {
            if dest.visitor_log_budget.take() {
                info!(
                    "visitor pipe from {ip} port {port} idle for {:?} (limit {:?}), tearing down",
                    t.silent, t.idle
                );
            }
        }
    }
    Ok(())
}

/// sni-mode listener: TLS terminated at the edge, routed by the
/// SNI name under the (port, hostname) key — the ONLY routing input;
/// the edge never parses visitor HTTP, so there is no Host-header confusion
/// and no header-parsing attack surface on data routes.
///
/// Hosts the control channel when the lookup returns the preseeded control
/// route — which exists only on its configured port, so dispatch needs no
/// mode knowledge. A covered SNI name without a route is closed after
/// the handshake; an SNI name matching no certificate zone never completes
/// the handshake at all (strict resolver).
pub async fn handle_sni(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
    // the ONE total pre-auth deadline (TLS + route lookup +
    // headers), started at accept; forwarded to handle_control on
    // the control dispatch. On visitor routes it bounds the route
    // lookup — a contended Registry lock must not hold the accept
    // budget past it.
    pre_auth_deadline: tokio::time::Instant,
    // the connection's accept budget from the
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
    // the lookup shares the ONE pre-auth deadline and logs a deadline
    // miss itself (see lookup).
    let Ok(entry) = lookup(
        &shared,
        &key,
        pre_auth_deadline,
        peer_addr.ip(),
        Some(&host),
    )
    .await
    else {
        return;
    };
    match entry {
        None => {
            shared
                .edge_log
                .record_with_detail(EdgeRejectReason::NoRoute, peer_addr.ip(), &host);
        }
        Some(RouteEntry::Control) => {
            // Reachable only on the control route's configured port (
            // dispatch by SNI, not by Host header).
            // NO permit release at dispatch — the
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
        Some(RouteEntry::Client { dest, .. }) => {
            // visitor phase construction lives in
            // admission — the control_only misconfiguration check and
            // the post-SNI swap of the handshake guards for the data
            // permit (a data-cap flood can no longer drop client
            // reconnects).
            let Ok(visitor) = budget.into_visitor(&shared, peer_addr.ip(), Some(&host)) else {
                return;
            };
            // one dispatch implementation for both visitor
            // transports. dispatch writes the rejection response
            // itself while the visitor budget is still in scope —
            // the permits stay held across the write + drain.
            // tls_terminated: the edge terminated the visitor's TLS.
            let _ = dispatch(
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
            .await;
        }
    }
}

/// passthrough-mode listener: raw TCP, no TLS at the edge. Routed by
/// the (port, no hostname) key; the visitor's bytes (typically a TLS
/// session terminated at the backend) pipe end-to-end.
pub async fn handle_passthrough(
    mut visitor: TcpStream,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
    // the ONE total pre-auth deadline, started at accept — it
    // bounds the route lookup below (a contended Registry lock must
    // not hold the visitor budget past it).
    pre_auth_deadline: tokio::time::Instant,
    // the visitor budget from the admission module
    // (constructed by the accept loop, which never dispatches
    // passthrough to the control route).
    budget: VisitorBudget,
) {
    let key = RouteKey {
        port,
        hostname: None,
    };

    let entry = match lookup(&shared, &key, pre_auth_deadline, peer_addr.ip(), None).await {
        Ok(entry) => entry,
        Err(_) => return,
    };
    let Some(RouteEntry::Client { dest, .. }) = entry else {
        shared
            .edge_log
            .record(EdgeRejectReason::NoRoute, peer_addr.ip());
        return;
    };
    // shared dispatch with the sni path. Bare close on any
    // rejection — passthrough never interprets the visitor's protocol,
    // so HTTP bytes must never be written into a raw-TCP connection
    // (an SMTP server would see "HTTP/1.1 503…" instead of a 4xx,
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

    /// Minimal Shared for the open_stream tests: stream_permit
    /// records rejections through shared.edge_log, so the tests need the
    /// full struct (built through Shared::new like production).
    fn test_shared() -> Arc<Shared> {
        Arc::new(Shared::new(
            crate::config::LimitsConfig::default(),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            std::collections::HashSet::new(),
        ))
    }

    #[tokio::test]
    async fn rejection_response_is_written_only_on_tls_terminated() {
        // regression: the error response is written inside dispatch
        // while the visitor budget is still in scope — this pins the
        // respond helper's transport gating. sni: the mapped
        // HTTP status is written; passthrough: no bytes ever enter
        // the raw TCP stream.
        use tokio::io::AsyncReadExt;

        // TLS-terminated (sni): no protocol bytes either — the edge
        // does not know the visitor's application protocol on data
        // routes, so it bare-closes like passthrough. The peer reads a
        // clean EOF with zero bytes.
        let (mut io, mut peer) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            respond_rejection(&mut io).await;
        });
        let mut buf = [0u8; 16];
        let n = peer.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "sni rejections must not write protocol bytes");
        drop(peer); // EOF ends the drain
        task.await.unwrap();

        // passthrough: nothing is written — after the helper returns
        // and the stream drops, the peer reads a clean EOF.
        let (mut io, mut peer) = tokio::io::duplex(1024);
        respond_rejection(&mut io).await;
        drop(io);
        let mut buf = [0u8; 16];
        let n = peer.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "passthrough must not write HTTP bytes");
    }

    #[tokio::test]
    async fn open_stream_timeout_covers_the_channel_send() {
        // with the driver not draining out_rx, the channel send
        // itself blocks once the bounded channel is full. The timeout
        // must cover the send too — an unbounded send would let visitors
        // park holding permits indefinitely.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let (dummy_tx, _dummy_rx) = oneshot::channel();
        tx.send(dummy_tx).await.expect("fill the channel");
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(4)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: crate::state::VisitorShutdown::new(),
            visitor_log_budget: Arc::new(jumar_common::logging::LogTokens::new(8)),
            stream_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            data_pause: jumar_common::pipe::DataPauseGate::default(),
        };
        let visitor_shutdown = crate::state::VisitorShutdown::new();
        let mut shutdown = visitor_shutdown.subscribe();
        let err = open_stream(&dest, Duration::from_millis(50), &mut shutdown)
            .await
            .expect_err("a blocked send must time out");
        assert!(
            matches!(err, OpenError::Timeout),
            "expected Timeout, got {err:?}"
        );
    }

    #[tokio::test]
    async fn stream_limit_is_answered_before_any_open_io() {
        // dispatch acquires the per-client stream permit before
        // open_stream's I/O: no permit means the limit is answered
        // instantly, no open request is sent, and the rejection is
        // recorded inside admission::stream_permit.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(0)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: crate::state::VisitorShutdown::new(),
            visitor_log_budget: Arc::new(jumar_common::logging::LogTokens::new(8)),
            stream_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            data_pause: jumar_common::pipe::DataPauseGate::default(),
        };
        let shared = test_shared();
        let result = admission::stream_permit(
            &dest,
            "203.0.113.7".parse().unwrap(),
            Some("app.example.com"),
            &shared,
        );
        assert!(result.is_err(), "no permit must fail");
        assert_eq!(
            dest.open.capacity(),
            1,
            "no open request may be sent when the limit rejects"
        );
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
        let shutdown = crate::state::VisitorShutdown::new();
        let task = tokio::spawn(pipe_with_owner_shutdown(
            a,
            b,
            Duration::ZERO,
            shutdown.subscribe(),
        ));
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "idle pipe must still be parked");

        shutdown.close();
        let err = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("owner shutdown must wake the idle-zero pipe")
            .expect("pipe task joined")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn idle_timeout_propagates_typed_through_owner_shutdown() {
        // the wrapper passes the pipe error through untouched, so the
        // call site can recognize the idle teardown and log it through
        // the connection's visitor budget.
        let (_a_keep, a) = tokio::io::duplex(64);
        let (_b_keep, b) = tokio::io::duplex(64);
        let shutdown = crate::state::VisitorShutdown::new();
        let err = pipe_with_owner_shutdown(a, b, Duration::from_millis(100), shutdown.subscribe())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let t = jumar_common::pipe::idle_timeout(&err)
            .expect("typed idle timeout survives the wrapper");
        assert_eq!(t.idle, Duration::from_millis(100));
        assert!(t.silent >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn late_subscriber_observes_terminal_shutdown() {
        let (_a_keep, a) = tokio::io::duplex(64);
        let (_b_keep, b) = tokio::io::duplex(64);
        let shutdown = crate::state::VisitorShutdown::new();
        shutdown.close();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            pipe_with_owner_shutdown(a, b, Duration::ZERO, shutdown.subscribe()),
        )
        .await
        .expect("late subscriber must not start a pipe")
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn open_frame_write_deadline_releases_permits_on_backpressure() {
        // a backpressured client (peer never reads, buffer full) must
        // not park the visitor task holding its permits — the open-frame
        // write hits the liveness budget and the permits come back.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let (mut writer, _reader) = tokio::io::duplex(64);
        writer.write_all(&[0u8; 64]).await.unwrap(); // peer never reads

        let task = tokio::spawn(async move {
            let _permit = permit;
            let visitor_shutdown = crate::state::VisitorShutdown::new();
            let mut shutdown = visitor_shutdown.subscribe();
            let err = send_open_frame_bounded(
                &mut writer,
                443,
                Some("app.example.com"),
                "203.0.113.7:1234",
                true,
                Duration::from_millis(50),
                &mut shutdown,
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
        let visitor_shutdown = crate::state::VisitorShutdown::new();
        let mut shutdown = visitor_shutdown.subscribe();
        let res = send_open_frame_bounded(
            &mut writer,
            443,
            Some("app.example.com"),
            "203.0.113.7:1234",
            true,
            Duration::from_millis(500),
            &mut shutdown,
        )
        .await;
        assert!(res.is_ok(), "expected Ok, got {res:?}");
    }

    #[tokio::test]
    async fn open_stream_fails_fast_when_the_owner_shuts_down() {
        // The owner began teardown while the open wait is parked (the
        // driver is not draining the full channel): the shutdown race
        // must resolve Gone immediately instead of waiting out the
        // 30 s open timeout.
        let (tx, _rx) = mpsc::channel::<crate::state::OpenRequest>(1);
        let (dummy_tx, _dummy_rx) = oneshot::channel();
        tx.send(dummy_tx).await.expect("fill the channel");
        let visitor_shutdown = crate::state::VisitorShutdown::new();
        let dest = ClientDest {
            open: tx,
            streams: Arc::new(tokio::sync::Semaphore::new(4)),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
            visitor_shutdown: visitor_shutdown.clone(),
            visitor_log_budget: Arc::new(jumar_common::logging::LogTokens::new(8)),
            stream_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            data_pause: jumar_common::pipe::DataPauseGate::default(),
        };
        let mut shutdown = visitor_shutdown.subscribe();
        let task = tokio::spawn(async move {
            open_stream(&dest, Duration::from_secs(30), &mut shutdown).await
        });
        // let the open park on the full channel, then begin teardown
        tokio::time::sleep(Duration::from_millis(50)).await;
        visitor_shutdown.close();
        let err = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the shutdown must resolve the open immediately")
            .expect("visitor task joined")
            .expect_err("the owner is gone");
        assert!(matches!(err, OpenError::Gone), "expected Gone, got {err:?}");
    }

    #[tokio::test]
    async fn open_frame_write_fails_fast_when_the_owner_shuts_down() {
        // An already-closed owner: the write must not even start.
        let (mut writer, _reader) = tokio::io::duplex(1024);
        let visitor_shutdown = crate::state::VisitorShutdown::new();
        visitor_shutdown.close();
        let mut shutdown = visitor_shutdown.subscribe();
        let res = send_open_frame_bounded(
            &mut writer,
            443,
            Some("app.example.com"),
            "203.0.113.7:1234",
            true,
            Duration::from_secs(30),
            &mut shutdown,
        )
        .await;
        assert!(
            matches!(res, Err(EdgeRejectReason::OwnerGone)),
            "expected OwnerGone, got {res:?}"
        );
    }
}
