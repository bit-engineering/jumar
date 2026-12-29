//! One control connection (v4, #91/#100): TCP + TLS setup, the slim
//! control handshake (auth + version only), then the yamux data plane
//! with a dedicated client-opened control stream driven by the sans-I/O
//! machine. Route changes are pushed as RouteSnapshots on the live
//! stream; identity changes tear the connection down first.

use jumar_common::logging::{info, sanitize_log_field, warn, LogBudget, LogDecision, LogTokens};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jumar_common::control::{frame, machine, Teardown};
use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::{parse_server_addr, ClientConfig, RouteConfig, CONTROL_PROTOCOL_V4};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::backend::{handle_request, DataPlaneConfig, OPEN_FRAME_TIMEOUT};
use crate::handshake::{build_handshake_request, parse_handshake_response, HandshakeOutcome};
use jumar_common::prefixed::PrefixedStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// #77: bound the TCP connect so a blackholed host cannot hang until the
/// kernel SYN timeout (~2 min) instead of following the backoff cadence.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Commands from the main loop to a live connection.
pub enum ConnCommand {
    /// Config reload changed only the routes → push a new desired-state
    /// snapshot on the existing control stream (#91).
    PushRoutes(Arc<Vec<RouteConfig>>),
    /// Config reload changed the identity (token/label/server/CA) → tear
    /// down first; the main loop redials (#91 amendment: a live old
    /// connection would win arbitration or leak its routes).
    Shutdown,
    /// #121/#151: non-route timing config changed on reload → apply to the
    /// live task without dropping visitor streams (new streams get the new
    /// backend connect timeout and stream idle timeout immediately; the
    /// machine's liveness timeout updates in place). Existing streams keep
    /// their spawn-time idle timeout.
    UpdateTiming {
        backend_connect_timeout_secs: u64,
        liveness_timeout_secs: u64,
        stream_idle_timeout_secs: u64,
    },
}

/// Messages from the control-stream reader task.
enum CtrlMsg {
    Event(machine::Event),
    Eof,
    ProtocolError(String),
}

async fn tls_connector(
    ca_cert: &Option<String>,
    ca_cert_only: bool,
) -> Result<tokio_rustls::TlsConnector, String> {
    // #212: ca_cert_only drops the built-in public roots — trust is
    // restricted to the configured CA. Fail closed if it is set without
    // a CA (validation rejects this at startup; defense in depth here).
    if ca_cert_only && ca_cert.is_none() {
        return Err("ca_cert_only requires ca_cert (#212)".to_string());
    }
    let mut roots = if ca_cert_only {
        rustls::RootCertStore::empty()
    } else {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    if let Some(path) = ca_cert {
        // #171: capped read (mirrors the server's #161) — a huge/sparse
        // file at the CA path must not be read whole on every dial.
        // #193: bounded async read — a FIFO at the CA path (open blocks
        // until a writer appears) or a stalled filesystem must not park
        // the dial task.
        let pem =
            jumar_common::fsutil::read_file_capped_async(path, jumar_common::fsutil::MAX_PEM_BYTES)
                .await?;
        // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile (#42).
        let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot parse {path}: {e}"))?;
        for c in certs {
            roots
                .add(c)
                .map_err(|e| format!("bad root cert in {path}: {e}"))?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Read control-stream frames and turn them into machine events. Same
/// shape as the server's reader (#100: thin adapter).
fn spawn_control_reader(
    mut rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    tx: mpsc::Sender<CtrlMsg>,
    max_frame_payload: u32,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // #148/#153: one token bucket over ALL incoming control-channel
        // frames (flat cost 1, burst 64, refill 10/s) — a flooding server
        // is closed as a protocol error instead of starving the driver's
        // tick/out_rx branches. Same limit as the server's reader.
        let mut rate = frame::FrameRateLimit::new();
        loop {
            let mut hdr = [0u8; frame::HEADER_LEN];
            if rd.read_exact(&mut hdr).await.is_err() {
                let _ = tx.send(CtrlMsg::Eof).await;
                return;
            }
            let h = match frame::decode_header(&hdr, max_frame_payload) {
                Ok(h) => h,
                Err(e) => {
                    let _ = tx.send(CtrlMsg::ProtocolError(e.to_string())).await;
                    return;
                }
            };
            if !rate.charge() {
                let _ = tx
                    .send(CtrlMsg::ProtocolError(
                        "control frame rate limit exceeded (#148/#153)".to_string(),
                    ))
                    .await;
                return;
            }
            let mut payload = vec![0u8; h.payload_len as usize];
            if rd.read_exact(&mut payload).await.is_err() {
                let _ = tx.send(CtrlMsg::Eof).await;
                return;
            }
            // #105: bounded channel — a flooding server backs up here
            // (TCP backpressure) instead of growing the queue without bound.
            if tx
                .send(CtrlMsg::Event(machine::Event::Frame {
                    now: std::time::Instant::now(),
                    msg_type: h.msg_type,
                    seq: h.seq,
                    payload,
                }))
                .await
                .is_err()
            {
                return;
            }
        }
    })
}

/// One connection attempt. Returns (was_connected, server_retry_after):
/// the second element is the server-directed reconnect delay from a
/// Retry-After header on 429/503 (#21), if any.
pub async fn run_connection(
    mut config: ClientConfig,
    routes: Arc<Vec<RouteConfig>>,
    mut cmd_rx: mpsc::Receiver<ConnCommand>,
) -> (bool, Option<Duration>) {
    let (host, port) = match parse_server_addr(&config.server_addr) {
        Ok(hp) => hp,
        Err(e) => {
            // Unreachable after startup validation; fail the attempt honestly.
            warn!("cannot parse server address {:?}: {e}", config.server_addr);
            return (false, None);
        }
    };
    let stream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!("cannot connect to {host}:{port}: {e}");
            return (false, None);
        }
        Err(_) => {
            warn!("connect to {host}:{port} timed out after {CONNECT_TIMEOUT:?}");
            return (false, None);
        }
    };
    // TCP keepalive (issue #8): detect silently dead peers (NAT idle
    // timeouts, router reconnects). Best effort — the v4 ping/pong
    // liveness is the primary mechanism (#91).
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(jumar_common::timing::TCP_KEEPALIVE_TIME)
        .with_interval(jumar_common::timing::TCP_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let connector = match tls_connector(&config.ca_cert, config.ca_cert_only).await {
        Ok(c) => c,
        Err(e) => {
            warn!("tls setup for {host}:{port} failed: {e}");
            return (false, None); // retry with backoff (ca_cert may appear later)
        }
    };
    let server_name = match ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(e) => {
            warn!("invalid server name {host:?}: {e}");
            return (false, None);
        }
    };
    let mut tls =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await
        {
            Ok(Ok(t)) => t,
            // #95: log the actual error — cert validation, reset and
            // timeout must be distinguishable in the logs.
            Ok(Err(e)) => {
                warn!("tls handshake with {host}:{port} failed: {e}");
                return (false, None);
            }
            Err(_) => {
                warn!("tls handshake with {host}:{port} timed out after {HANDSHAKE_TIMEOUT:?}");
                return (false, None);
            }
        };

    // Control handshake (v4): HTTP/1.1 Upgrade with Bearer auth and the
    // version offer only (#91 amendment §2).
    let request = build_handshake_request(&host, &config.token);
    // #95: a failed write was previously silent — log it.
    if let Err(e) = tls.write_all(request.as_bytes()).await {
        warn!("cannot send handshake request to {host}:{port}: {e}");
        return (false, None);
    }

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame (issue #10).
    // #33: total byte cap, mirroring the server's header cap — a
    // malicious/buggy server must not grow this buffer without bound.
    let (buf, header_end) = match read_headers(&mut tls, HANDSHAKE_TIMEOUT, 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::TooLarge) => {
            warn!("handshake response headers too large from {host}:{port}");
            return (false, None);
        }
        Err(e) => {
            // #95: keep the reason — Closed vs Deadline look identical
            // without it (HeaderReadError is Debug-only).
            warn!("no handshake response from {host}:{port}: {e:?}");
            return (false, None);
        }
    };
    let leftover = buf[header_end..].to_vec();
    match parse_handshake_response(&buf) {
        Ok(HandshakeOutcome::Upgraded) => {
            info!("upgraded to {CONTROL_PROTOCOL_V4}");
        }
        Ok(HandshakeOutcome::Throttled {
            status,
            retry_after,
        }) => {
            warn!("server throttled the handshake ({status:?}), retry-after: {retry_after:?}");
            return (false, retry_after);
        }
        Err(msg) => {
            // #115: msg can embed the server-controlled X-Jumar-Error
            // header — sanitize before logging.
            warn!(
                "handshake with {host}:{port} failed: {}",
                sanitize_log_field(&msg, 256)
            );
            return (false, None);
        }
    }

    // Data plane: yamux over the TLS stream (with any leftover handshake
    // bytes prepended). The client opens exactly one stream — the control
    // stream; the server opens one stream per incoming visitor (#91
    // amendment §3).
    let io = PrefixedStream {
        prefix: std::io::Cursor::new(leftover),
        inner: tls,
    };
    // The edge IP as connected (for the PROXY line destination; the
    // destination PORT comes from each stream frame).
    let edge_ip: Option<IpAddr> = io.inner.get_ref().0.peer_addr().ok().map(|a| a.ip());
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);

    // Open the control stream (the one client-opened stream, #91 §3).
    let control = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_new_outbound(cx)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!("cannot open control stream to {host}:{port}: {e}");
            return (true, None);
        }
        Err(_) => {
            warn!("opening control stream to {host}:{port} timed out");
            return (true, None);
        }
    };
    let (ctrl_rd, mut ctrl_w) = tokio::io::split(control.compat());

    // The sans-I/O machine (#100): construction emits the Hello.
    // #114: the liveness timeout is configurable (was hardcoded 15 s via
    // Config::default()); the operator aligns it with the server's
    // limits.liveness_timeout_secs — the value is not negotiated.
    let mut cfg = machine::Config {
        liveness_timeout: config.liveness_timeout(),
        ..machine::Config::default()
    };
    let (mut machine, initial) = machine::Machine::new_client(
        cfg.clone(),
        std::time::Instant::now(),
        config.client_id.clone(),
        0,
    );
    // #105: bounded — a flooding server backs up against TCP instead of
    // growing this queue without bound.
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlMsg>(32);
    let reader = spawn_control_reader(ctrl_rd, ctrl_tx, cfg.max_frame_payload);

    let mut routes = routes;
    let mut pending: VecDeque<machine::Event> = VecDeque::new();
    // Write the initial actions (the Hello) directly, then run the loop.
    if !write_actions(&mut ctrl_w, initial, &cfg, &host, port).await {
        reader.abort();
        return (true, None);
    }

    let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);
    let mut unknown_logs = LogBudget::every_k(64);
    // #107/#137/#176 step 4: bound concurrent inbound streams (derived
    // from the client's expected_visitors_per_client, 4×V, default 256
    // — without it a malicious server pins ~1 MiB per stalled open
    // frame plus task overhead).
    let max_inbound = config.max_inbound_streams();
    let inbound_streams = Arc::new(Semaphore::new(max_inbound));
    // #168/#192: per-connection budget for ALL stream-open warnings in
    // handle_request (a malicious server must not flood the client log
    // via repeated StreamOpenV4 frames on any warning path).
    let proxy_log_budget = Arc::new(LogTokens::new(8));
    // #247: one data-plane config cloned into every inbound stream task;
    // the open-frame bound is its own constant, decoupled from the
    // control liveness knob (backend.rs::OPEN_FRAME_TIMEOUT).
    let mut data_plane = DataPlaneConfig {
        routes: routes.clone(),
        edge_ip,
        backend_connect_timeout: config.backend_connect_timeout(),
        open_frame_timeout: OPEN_FRAME_TIMEOUT,
        stream_idle_timeout: config.stream_idle_timeout(),
        proxy_log_budget: proxy_log_budget.clone(),
    };
    // #167/#176 step 4: data-plane stream-open RATE limit (token bucket;
    // derived 8×V per second, burst = max_inbound_streams()). The
    // semaphore bounds concurrency only — a malicious server could
    // otherwise churn tasks/backend dials/logs at an unbounded rate.
    let mut inbound_rate = frame::FrameRateLimit::with_limits(
        u32::try_from(max_inbound).unwrap_or(u32::MAX),
        config.max_inbound_streams_per_sec() as f64,
    );
    // #167: separate counter for rate-limit rejections (distinct from the
    // concurrency-limit counter below).
    let mut rate_rejections: u64 = 0;
    // #143: u64 + saturating — a malicious server cannot overflow the
    // counter into a debug panic or a release wrap that restarts logging.
    let mut stream_rejections: u64 = 0;
    // #134: per-connection cap on logged server-controlled Result details,
    // mirroring the server's #115 counter — a malicious server must not be
    // able to flood the client log with nonterminal Result frames.
    let mut result_logs = LogBudget::first_then_suppress(8);
    // #128: JoinHandles of the spawned request tasks, aborted at teardown.
    // #128/#247: a JoinSet reaps finished tasks itself (try_join_next on
    // the tick) and aborts all remaining tasks on teardown/drop.
    let mut request_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    let reason: Teardown = 'drive: loop {
        while let Some(ev) = pending.pop_front() {
            if !process(
                &mut machine,
                ev,
                &mut ctrl_w,
                &mut pending,
                &routes,
                &cfg,
                &host,
                port,
                &mut unknown_logs,
                &mut result_logs,
            )
            .await
            {
                break 'drive Teardown::MachineClosed;
            }
        }
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ConnCommand::PushRoutes(new_routes)) => {
                        info!("config reloaded — pushing route snapshot ({} routes)", new_routes.len());
                        routes = new_routes;
                        data_plane.routes = routes.clone();
                        pending.push_back(machine::Event::PushSnapshot {
                            routes: routes.iter().map(|r| r.edge.normalized()).collect(),
                        });
                    }
                    Some(ConnCommand::Shutdown) => {
                        break 'drive Teardown::IdentityChange;
                    }
                    Some(ConnCommand::UpdateTiming {
                        backend_connect_timeout_secs,
                        liveness_timeout_secs,
                        stream_idle_timeout_secs,
                    }) => {
                        // #121/#151: apply non-route timing changes to the live
                        // task — new inbound streams get the new backend
                        // connect timeout and stream idle timeout immediately
                        // (read per spawn from this config); the machine's
                        // liveness timeout updates in place (outstanding
                        // pings keep their send timestamps). No visitor
                        // stream is dropped; existing streams keep their
                        // spawn-time idle timeout. #247: the open-frame
                        // deadline is NOT live-mutable — it is the fixed
                        // OPEN_FRAME_TIMEOUT, decoupled from liveness.
                        config.backend_connect_timeout_secs = backend_connect_timeout_secs;
                        config.liveness_timeout_secs = liveness_timeout_secs;
                        config.stream_idle_timeout_secs = stream_idle_timeout_secs;
                        data_plane.backend_connect_timeout = config.backend_connect_timeout();
                        data_plane.stream_idle_timeout = config.stream_idle_timeout();
                        cfg.liveness_timeout = config.liveness_timeout();
                        machine.set_liveness_timeout(cfg.liveness_timeout, Instant::now());
                        info!(
                            "timing config applied on the live connection (#121/#151): backend_connect_timeout_secs={backend_connect_timeout_secs}, liveness_timeout_secs={liveness_timeout_secs}, stream_idle_timeout_secs={stream_idle_timeout_secs}"
                        );
                    }
                    None => break 'drive Teardown::CommandChannelClosed,
                }
            }
            msg = ctrl_rx.recv() => {
                match msg {
                    Some(CtrlMsg::Event(ev)) => pending.push_back(ev),
                    Some(CtrlMsg::Eof) => break 'drive Teardown::ControlStreamClosed,
                    Some(CtrlMsg::ProtocolError(e)) => {
                        warn!("control stream to {host}:{port}: frame error: {e}");
                        break 'drive Teardown::FrameError(e.to_string());
                    }
                    None => break 'drive Teardown::ControlChannelClosed,
                }
            }
            _ = tick.tick() => {
                pending.push_back(machine::Event::Tick { now: std::time::Instant::now() });
                // #128: reap finished request tasks so the set does not
                // grow for the whole connection lifetime.
                while request_tasks.try_join_next().is_some() {}
            }
            item = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                match item {
                    Some(Ok(stream)) => {
                        // A visitor stream from the server (#61/#63).
                        // #167: charge the data-plane rate bucket first —
                        // exceeding drops the stream with a rate-limited
                        // warn (NOT a connection kill: a malicious server
                        // must not be able to kill the tunnel, only be
                        // throttled).
                        let mut rate_ok = true;
                        {
                            let bucket = &mut inbound_rate;
                            if !bucket.charge() {
                                rate_ok = false;
                                rate_rejections = rate_rejections.saturating_add(1);
                                if rate_rejections <= 8 {
                                    warn!(
                                        "connection to {host}:{port}: inbound stream rate limit ({} /s) exceeded — dropping stream (#167)",
                                        config.max_inbound_streams_per_sec()
                                    );
                                } else if rate_rejections == 9 {
                                    warn!(
                                        "connection to {host}:{port}: further inbound stream rate rejections not logged (#167)"
                                    );
                                }
                            }
                        }
                        if !rate_ok {
                            // Stream dropped by the rate limit — no task,
                            // no permit, no backend dial.
                            continue;
                        }
                        // #107: acquire the inbound-stream permit BEFORE
                        // spawning — no task, no buffer, unless capacity
                        // exists. The open-frame deadline (the fixed
                        // OPEN_FRAME_TIMEOUT, #247) bounds how long a
                        // permit can be held by a stalled stream.
                        match inbound_streams.clone().try_acquire_owned() {
                            Ok(permit) => {
                                // #128: the JoinSet holds the task —
                                // teardown aborts all request tasks (yamux's
                                // Drop does not wake parked streams in the
                                // Closing state, so without this the tasks
                                // would leak across reconnects).
                                request_tasks.spawn(handle_request(
                                    stream.compat(),
                                    permit,
                                    data_plane.clone(),
                                ));
                            }
                            Err(_) => {
                                stream_rejections = stream_rejections.saturating_add(1);
                                if stream_rejections <= 8 {
                                    warn!(
                                        "connection to {host}:{port}: inbound stream limit ({max_inbound}) reached — dropping stream (#107)"
                                    );
                                } else if stream_rejections == 9 {
                                    warn!(
                                        "connection to {host}:{port}: further inbound stream rejections not logged (#107)"
                                    );
                                }
                            }
                        }
                    }
                    Some(Err(e)) => break 'drive Teardown::ConnectionError(e.to_string()),
                    None => break 'drive Teardown::ConnectionClosedByPeer,
                }
            }
        }
    };

    // Flush + graceful close, same rationale as the server: a final
    // frame (e.g. the SEQ_EXHAUSTED farewell) must reach the socket
    // before the connection is dropped.
    let flush = async {
        while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
    };
    let _ = tokio::time::timeout(jumar_common::timing::CLOSE_DRAIN_TIMEOUT, flush).await;
    let _ = tokio::time::timeout(
        jumar_common::timing::CLOSE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_close(cx)),
    )
    .await;

    reader.abort();
    // #128: abort all request tasks — yamux's Drop for Connection does
    // not wake parked streams in the Closing/Closed states, so without
    // this the tasks (and their backend sockets/permits) would survive
    // the teardown and leak across reconnects. (JoinSet's own Drop would
    // abort them too; explicit is clearer.)
    request_tasks.abort_all();
    warn!("connection to {host}:{port} ended: {reason}");
    (true, None)
}

/// Write Send actions to the control stream. Returns false on write
/// failure.
async fn write_actions(
    w: &mut tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
    actions: Vec<machine::Action>,
    cfg: &machine::Config,
    host: &str,
    port: u16,
) -> bool {
    for a in actions {
        if let machine::Action::Send { seq, msg } = a {
            let payload = msg.encode();
            // #104: never emit a frame beyond the protocol cap.
            if payload.len() > cfg.max_frame_payload as usize {
                warn!(
                    "control stream to {host}:{port}: outbound {} B frame exceeds the cap — closing (internal error)",
                    payload.len()
                );
                return false;
            }
            let mut buf = Vec::with_capacity(frame::HEADER_LEN + payload.len());
            frame::encode_frame(msg.type_id(), seq, &payload, &mut buf);
            // #106: same backpressure-deadlock guard as the server — a
            // peer that stops reading must not stall this task forever
            // (yamux poll_write pends on a waker only the connection poll
            // can fire). Bound the stall by a full liveness timeout.
            match tokio::time::timeout(cfg.liveness_timeout, w.write_all(&buf)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!("control stream to {host}:{port}: write failed: {e}");
                    return false;
                }
                Err(_) => {
                    warn!(
                        "control stream to {host}:{port}: write stalled for {:?} (peer not reading) — reconnecting (#106)",
                        cfg.liveness_timeout
                    );
                    return false;
                }
            }
        }
    }
    true
}

/// Feed one event to the machine and drain the actions. Returns false
/// when the connection must be torn down. Self-targeted feedback
/// (ReadyForSnapshot) goes back into `pending`.
#[allow(clippy::too_many_arguments)]
async fn process(
    machine: &mut machine::Machine,
    event: machine::Event,
    ctrl_w: &mut tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
    pending: &mut VecDeque<machine::Event>,
    routes: &Arc<Vec<RouteConfig>>,
    cfg: &machine::Config,
    host: &str,
    port: u16,
    unknown_logs: &mut LogBudget,
    result_logs: &mut LogBudget,
) -> bool {
    let actions = machine.handle(event);
    for action in actions {
        match action {
            send @ machine::Action::Send { .. } => {
                if !write_actions(ctrl_w, vec![send], cfg, host, port).await {
                    return false;
                }
            }
            machine::Action::Close(reason) => {
                match &reason {
                    machine::CloseReason::ProtocolError(e) => {
                        warn!("connection to {host}:{port}: protocol error: {e}")
                    }
                    machine::CloseReason::SeqExhausted => {
                        warn!("connection to {host}:{port}: seq exhausted — reconnecting")
                    }
                    machine::CloseReason::Rejected { code, detail } => {
                        warn!(
                            "connection to {host}:{port}: rejected ({code:?}): {}",
                            sanitize_log_field(detail, 256)
                        )
                    }
                    machine::CloseReason::PeerDead => {
                        warn!("connection to {host}:{port}: server dead (liveness timeout)")
                    }
                    machine::CloseReason::WaitExpired => {
                        warn!(
                            "connection to {host}:{port}: arbitration wait expired — reconnecting"
                        )
                    }
                    machine::CloseReason::Superseded => {
                        warn!(
                            "connection to {host}:{port}: superseded — a live connection holds this owner key"
                        )
                    }
                }
                return false;
            }
            machine::Action::ReadyForSnapshot => {
                pending.push_back(machine::Event::PushSnapshot {
                    routes: routes.iter().map(|r| r.edge.normalized()).collect(),
                });
            }
            machine::Action::SnapshotApplied { accepted, rejected } => {
                if !accepted.is_empty() {
                    // #115: the ack echoes come from the server — a
                    // malicious server controls these strings, so the
                    // joined line is sanitized before logging.
                    let joined = accepted
                        .iter()
                        .map(jumar_common::format_edge)
                        .collect::<Vec<_>>()
                        .join(", ");
                    info!("registered: {}", sanitize_log_field(&joined, 512));
                }
                if !rejected.is_empty() {
                    // Loud and precise: the client keeps its config as the
                    // truth and re-pushes on the next change (#91
                    // amendment §5 — no rollback, KISS). #115: sanitized —
                    // keys and details arrive from the server.
                    let joined = rejected
                        .iter()
                        .map(|r| format!("{}:{}", jumar_common::format_edge(&r.key), r.detail))
                        .collect::<Vec<_>>()
                        .join(", ");
                    warn!("rejected routes: {}", sanitize_log_field(&joined, 512));
                }
            }
            machine::Action::ResultReceived {
                code,
                detail,
                in_reply_to,
            } => {
                // #134: server-controlled detail — sanitized and
                // rate-limited per connection (mirrors the server's #115),
                // so a malicious server cannot flood the log with
                // nonterminal Result frames.
                match result_logs.check() {
                    LogDecision::Log { .. } => {
                        warn!(
                            "connection to {host}:{port}: Result from server (code {code}, in_reply_to {in_reply_to}): {}",
                            sanitize_log_field(&detail, 256)
                        );
                    }
                    LogDecision::Suppress => {
                        warn!(
                            "connection to {host}:{port}: further Result details from this server are not logged (#134)"
                        );
                    }
                    LogDecision::Silent => {}
                }
            }
            machine::Action::PongMatched { .. } => {
                // Liveness proof — nothing to do client-side.
            }
            machine::Action::UnknownTypeSkipped { msg_type, seq, len } => {
                if let LogDecision::Log { count } = unknown_logs.check() {
                    warn!(
                        "connection to {host}:{port}: skipped unknown message type {msg_type:#04x} (seq {seq}, {len} B){}",
                        if count > 1 {
                            format!(" — {count} total")
                        } else {
                            String::new()
                        }
                    );
                }
            }
            // Server-only actions — unreachable on a client machine.
            machine::Action::HelloReceived { .. } | machine::Action::SnapshotReceived { .. } => {
                warn!("connection to {host}:{port}: unexpected server-side action");
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ca_cert_only_without_ca_fails_closed() {
        // #212: defense in depth — validation rejects this at startup,
        // the connector refuses it too (trusting nothing would break
        // every dial silently).
        let err = match tls_connector(&None, true).await {
            Err(e) => e,
            Ok(_) => panic!("ca_cert_only without ca_cert must fail"),
        };
        assert!(err.contains("ca_cert_only requires ca_cert"), "{err}");
    }

    #[tokio::test]
    async fn default_path_builds_public_roots() {
        // No CA, no ca_cert_only: the built-in public roots path.
        assert!(tls_connector(&None, false).await.is_ok());
    }
}
