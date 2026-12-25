//! jumar server — edge component.
//!
//! Terminates TLS on the configured sni-mode listeners (one or more
//! wildcard certificates, selected by SNI; unmatched SNI names are refused
//! at the handshake, #73/#83). Listeners route exclusively by the SNI name
//! under the (port, optional hostname) key (#66) — the edge never parses
//! visitor HTTP (#83). The reserved `control` address dispatches to the
//! control channel (HTTP Upgrade + Bearer auth + route headers, see
//! docs/PROTOCOL.md) on its configured port; passthrough listeners pipe
//! raw TCP end-to-end.

mod config;
mod edge;
mod http;
mod limits;
mod pipe;
mod register;
mod state;
mod tls;

use jumar_common::logging::{error, info, warn};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};

use config::validate_config;
use http::{header, header_all, send_401, send_simple, RESP_400, RESP_431};
use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::{
    format_edge, is_valid_client_label, normalize_hostname, parse_edge, ControlVersion,
    ListenerMode, RouteKey, ServerConfig, CONTROL_PROTOCOL_V1, CONTROL_PROTOCOL_V2,
    CONTROL_PROTOCOL_V3,
};
use limits::{ConnLimiter, FailureTracker, RateLimiter};
use state::{ClientDest, ConnHandle, Dest, OpenRequest, Owner, Principal, RouteEntry, Shared};
use tls::{build_tls_config, spawn_pem_watcher, PendingReload, SniRecorder};
use tokio_util::compat::TokioAsyncReadCompatExt;

// ---------------------------------------------------------------------------
// Control channel (on :443, via HTTP Upgrade)
// ---------------------------------------------------------------------------

/// Handle a request to the reserved control address: authenticate via
/// Bearer token, register the X-Jumar-Route headers, answer 101, then run
/// the yamux data plane on the TLS stream. Dispatched by SNI (#83), so the
/// handshake header block is read here.
async fn handle_control(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
) {
    // #16: canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs and in the
    // StreamHello frame's visitor address.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();
    let ip = peer_addr.ip();

    // #83: read the handshake header block here (previously read by
    // handle_https for Host-based dispatch). Same caps as before: one total
    // deadline, 64 KiB, 64 headers.
    let (buf, _) = match read_headers(&mut tls, shared.limits.header_timeout(), 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::Deadline) => {
            warn!("control {peer}: total header deadline exceeded");
            return;
        }
        Err(HeaderReadError::TooLarge) => {
            let _ = tls.write_all(RESP_431).await;
            return;
        }
        Err(HeaderReadError::Closed) => return,
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    {
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => {
                let _ = tls.write_all(RESP_400).await;
                warn!("control {peer}: unparseable handshake request");
                return;
            }
        }
    }
    let headers = &headers[..];

    // #3: per-IP handshake rate limit, before any auth work.
    if !shared.control_rate.allow(ip) {
        warn!("control {peer}: handshake rate limit exceeded");
        send_simple(&mut tls, "429 Too Many Requests", "Retry-After: 60\r\n").await;
        return;
    }

    let token = header(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let client_id = header(headers, "x-jumar-client")
        .map(str::trim)
        .unwrap_or("");
    let raw_routes: Vec<&str> = header_all(headers, "x-jumar-route");

    // Protocol version negotiation (rolling upgrades from 0.1.x clients):
    // the version determines the stream-open frame type for ALL streams on
    // the connection — v1 hostname string, v2 StreamHello, v3 StreamOpenV3
    // (adds raw-TCP routes, #61).
    let version = match header(headers, "upgrade") {
        Some(CONTROL_PROTOCOL_V3) => ControlVersion::V3,
        Some(CONTROL_PROTOCOL_V2) => ControlVersion::V2,
        Some(CONTROL_PROTOCOL_V1) => ControlVersion::V1,
        other => {
            let _ = tls
                .write_all(http::unsupported_version_response(other).as_bytes())
                .await;
            warn!("control {peer}: unsupported protocol version {other:?}");
            return;
        }
    };

    // Authenticate: SHA-256(token) lookup into the principal table (#58).
    // The principal — not the client label — is what ownership binds to.
    let principal = token.and_then(|t| shared.principals.get(&jumar_common::token_key(t)));
    let Some(principal) = principal else {
        // #5: count bad-token failures per source IP; over the threshold
        // the response changes from 401 to 429. Valid tokens are unaffected.
        if shared.auth_failures.record(ip) {
            warn!("control {peer}: bad token, over failure threshold -> 429");
            send_simple(&mut tls, "429 Too Many Requests", "Retry-After: 60\r\n").await;
        } else {
            warn!("control {peer}: bad or missing bearer token");
            send_401(&mut tls, "unauthorized").await;
        }
        return;
    };
    // Auth succeeded: reset the failure counter for this source IP.
    shared.auth_failures.reset(ip);
    if !is_valid_client_label(client_id) {
        // 400, not 401: the token was fine, the label is malformed/missing.
        let _ = tls
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        warn!("control {peer}: missing or invalid x-jumar-client");
        return;
    }
    let client_id = client_id.to_string();
    // #58: ownership is the (principal, label) pair. #70: one Owner per
    // connection, shared by all its route entries via Arc.
    let owner = Arc::new(Owner {
        principal: principal.id.clone(),
        label: client_id.clone(),
    });

    // #70: global backstop on live control connections, across all
    // principals. Fail fast rather than queue behind the cap.
    let Ok(_conn_permit) = shared.control_semaphore.clone().try_acquire_owned() else {
        warn!("control {peer}: global connection cap reached -> 429");
        send_simple(&mut tls, "429 Too Many Requests", "Retry-After: 60\r\n").await;
        return;
    };

    // #66: parse every X-Jumar-Route header with the shared grammar.
    // Malformed values are rejected per-route (echoed in X-Jumar-Rejected)
    // instead of failing the whole handshake; the parsed keys go to
    // registration, which validates them against grants and listeners.
    let route_count = raw_routes.len();
    let mut requested: Vec<RouteKey> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for raw in raw_routes {
        match parse_edge(raw) {
            Ok(key) => requested.push(key),
            Err(e) => {
                warn!("control {peer}: invalid route header {raw:?}: {e}");
                rejected.push(format!("{}:invalid_route", raw.trim()));
            }
        }
    }
    // #62/#66: registration policy = the principal's grants + the listener
    // table + the negotiated version.
    let policy = register::RoutePolicy {
        allowed_hostnames: principal.allowed_hostnames.clone(),
        allowed_tcp_ports: principal.allowed_tcp_ports.clone(),
        listener_modes: shared.listener_modes.clone(),
        version,
        max_routes: shared.limits.max_routes_per_handshake,
        max_owners_per_principal: shared.limits.max_owners_per_principal,
    };
    let shutdown = Arc::new(Notify::new());
    let (out_tx, out_rx) = mpsc::channel::<OpenRequest>(64);
    // #13: bounds concurrent request streams on this connection.
    let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client));
    let registration = {
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        register::register(
            &mut conns,
            &mut routes_map,
            &policy,
            &owner,
            &requested,
            ConnHandle {
                shutdown: shutdown.clone(),
                streams: streams.clone(),
            },
            ClientDest {
                open: out_tx.clone(),
                streams: streams.clone(),
                version,
            },
        )
    };
    if let Some(old) = registration.evicted {
        // #6: soft-drain — new requests already route to the new
        // connection; let the old one's in-flight streams finish first.
        spawn_drain(old, shared.limits.max_streams_per_client);
    }
    let accepted = registration.accepted;
    // Grammar rejections from header parsing first, then registration's.
    rejected.extend(registration.rejected);

    // #70: live-owner cap for this principal reached — refuse before
    // anything was registered or evicted.
    if registration.owner_cap_exceeded {
        warn!(
            "control {peer}: principal {} label {client_id:?}: live-owner cap reached -> 429",
            owner.principal
        );
        send_simple(
            &mut tls,
            "429 Too Many Requests",
            "Retry-After: 60\r\nX-Jumar-Error: too many live owners for this principal\r\n",
        )
        .await;
        return;
    }

    // No acceptable routes → fail the handshake instead of upgrading into a
    // dead tunnel: 400 if no routes were requested, 403 if all were rejected.
    if accepted.is_empty() {
        let (code, _reason) = if route_count == 0 {
            ("400 Bad Request", "no route headers")
        } else {
            ("403 Forbidden", "all routes rejected")
        };
        let resp = http::rejected_response(code, &rejected);
        let _ = tls.write_all(resp.as_bytes()).await;
        warn!("control {peer}: {client_id:?} rejected all routes ({code}): {rejected:?}");
        return;
    }

    // Answer 101 with the per-route result headers, echoing the negotiated
    // protocol version so the client can verify it.
    let protocol = version.as_str();
    let resp = http::switching_protocols_response(protocol, &accepted, &rejected);
    if tls.write_all(resp.as_bytes()).await.is_err() {
        // Roll back the registration we just made (guarded inside:
        // a newer connection may already have taken over in the meantime).
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        register::unregister_if_current(&mut conns, &mut routes_map, &owner, &shutdown);
        return;
    }
    info!(
        "control {peer}: principal {} label {client_id:?} accepted {accepted:?} rejected {rejected:?}",
        owner.principal
    );

    // Data plane: yamux over the TLS stream. The server only opens outbound
    // streams (one per incoming request); the client never opens any.
    let conn = yamux::Connection::new(tls.compat(), yamux::Config::default(), yamux::Mode::Server);
    drive_control(
        conn,
        out_rx,
        shutdown.clone(),
        client_id.clone(),
        peer.clone(),
    )
    .await;

    // Only clean up if this connection is still the registered one — a
    // newer connection with the same client label may have replaced it, and
    // its routes must survive (guarded inside unregister_if_current; #17:
    // the purge happens while still holding the conns lock).
    let still_current = {
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        register::unregister_if_current(&mut conns, &mut routes_map, &owner, &shutdown)
    };
    warn!(
        "control {peer}: principal {} label {client_id:?} disconnected, routes removed: {still_current}",
        owner.principal
    );
}

/// Drive the yamux data plane of one control connection. yamux 0.14 is
/// poll-based: a single poll_fn interleaves poll_new_outbound (pending stream
/// opens) with poll_next_inbound (drives the socket), so only one closure
/// borrows the connection.
async fn drive_control(
    mut conn: yamux::Connection<
        tokio_util::compat::Compat<tokio_rustls::server::TlsStream<TcpStream>>,
    >,
    mut out_rx: mpsc::Receiver<OpenRequest>,
    shutdown: Arc<Notify>,
    client_id: String,
    peer: String,
) {
    let mut pending_out: VecDeque<OpenRequest> = VecDeque::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.notified() => break,
            req = out_rx.recv() => {
                match req {
                    Some(r) => pending_out.push_back(r),
                    None => break,
                }
            }
            item = futures::future::poll_fn(|cx| {
                if !pending_out.is_empty() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            let r = pending_out.pop_front().unwrap();
                            let _ = r.send(Ok(s));
                        }
                        Poll::Ready(Err(e)) => {
                            let r = pending_out.pop_front().unwrap();
                            let _ = r.send(Err(std::io::Error::other(e)));
                        }
                        Poll::Pending => {}
                    }
                }
                conn.poll_next_inbound(cx)
            }) => {
                match item {
                    Some(Ok(_)) => {
                        // Clients never open streams on the control connection.
                        warn!("control {peer}: {client_id:?} opened unexpected stream, closing");
                        break;
                    }
                    Some(Err(e)) => {
                        warn!("control {peer}: connection error: {e}");
                        break;
                    }
                    None => break,
                }
            }
        }
    }
}

/// Grace backstop for soft-drain (#6): a stuck in-flight stream must not
/// hold an evicted connection forever.
const DRAIN_GRACE: Duration = Duration::from_secs(60);

/// Shut down an evicted connection once its in-flight request streams have
/// finished (#6): waits until all stream permits are returned (zero
/// in-flight) or the grace backstop hits, then signals shutdown. Runs in
/// its own task so the new connection's handshake is never delayed.
fn spawn_drain(old: ConnHandle, max_streams: usize) {
    tokio::spawn(async move {
        let deadline = Instant::now() + DRAIN_GRACE;
        loop {
            if old.streams.available_permits() >= max_streams || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // #23: notify_one stores a permit when no one is waiting, so the
        // shutdown signal cannot be lost between the driver's select
        // iterations (notify_waiters could be).
        old.shutdown.notify_one();
    });
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — needed by the TLS stack
    // and by ureq for the self-update download (#38).
    // Must be installed before any TLS use, including the flags below.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let path = match jumar_common::startup::parse_arg(
        "jumar-server",
        std::env::args().nth(1),
        std::env::args().nth(2),
        "server.toml",
    ) {
        jumar_common::startup::Action::Exit => return,
        jumar_common::startup::Action::ExitFailure => std::process::exit(1),
        jumar_common::startup::Action::Config(p) => p,
    };
    let config: ServerConfig = jumar_common::startup::load_config(&path).unwrap_or_else(|e| {
        // #76: pre-init — no logging subscriber yet, error! would be dropped.
        eprintln!("{e}");
        std::process::exit(1);
    });
    if let Err(e) = validate_config(&config) {
        // #76: pre-init, see above.
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    }

    // #4: structured logging — installed once the config is known.
    jumar_common::logging::init(&config.log);
    // #84: first log line — build info, so a stale binary is obvious in
    // logs and test output. The JUMAR_GIT_* vars come from this crate's
    // build.rs (env! only sees the compiling crate's variables).
    jumar_common::build_info::log_build_info(
        env!("CARGO_PKG_NAME"),
        env!("JUMAR_GIT_COMMIT"),
        env!("JUMAR_GIT_COMMITTED_AT"),
        env!("JUMAR_GIT_DIRTY"),
    );
    // #77: the config holds plaintext tokens — warn if it is readable
    // by group/others (after init; pre-init warn! is dropped).
    jumar_common::startup::warn_if_config_exposed(&path);

    // #25/#35: graceful shutdown on SIGTERM/SIGINT — installed early,
    // before the certificate retry loop, so docker stop does not wait out the
    // SIGKILL grace period even while certificates are still loading.
    // Exiting directly is fine: the routing table is in-memory and
    // clients re-register on reconnect.
    #[cfg(unix)]
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("cannot install SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("cannot install SIGINT handler");
        tokio::select! {
            _ = term.recv() => info!("SIGTERM received, shutting down"),
            _ = int.recv() => info!("SIGINT received, shutting down"),
        }
        std::process::exit(0);
    });

    // Certificate files may not be readable yet at startup (freshly mounted
    // volume, an external ACME client mid-renewal); retry with backoff
    // before giving up.
    let mut tls_config = None;
    let mut pending_reloads: Vec<PendingReload> = Vec::new();
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok((c, reloads)) => {
                tls_config = Some(c);
                pending_reloads = reloads;
                break;
            }
            Err(e) => {
                warn!("cannot load certificates (attempt {attempt}/30): {e}");
                tokio::time::sleep(wait).await;
                wait = std::cmp::min(wait * 2, Duration::from_secs(60));
            }
        }
    }
    let tls_config = tls_config.unwrap_or_else(|| std::process::exit(1));
    // #55: watch PEM certificate files so externally renewed certificates
    // are picked up without a restart. #82/C8: supervise the handle — the
    // watcher loop never exits normally, so any exit means reloads stopped
    // (e.g. a panic) and must be logged, not swallowed.
    if let Some(handle) = spawn_pem_watcher(pending_reloads) {
        tokio::spawn(async move {
            match handle.await {
                Ok(()) => warn!("tls: PEM watcher exited — certificate reloads stopped"),
                Err(e) => warn!("tls: PEM watcher failed: {e} — certificate reloads stopped"),
            }
        });
    }

    // #66: the control route is preseeded under its (port, hostname) key —
    // exactly one route, on its configured sni-mode port. Lookups on
    // other ports or modes simply miss it (structural, no special-casing).
    let control_host = normalize_hostname(
        config
            .control
            .hostname
            .as_deref()
            .expect("control hostname validated at startup"),
    );
    let control_key = RouteKey {
        port: config.control.port,
        hostname: Some(control_host),
    };
    let mut routes = HashMap::new();
    routes.insert(
        control_key.clone(),
        RouteEntry {
            owner: None, // internal control route — unclaimable by clients
            dest: Dest::Control,
        },
    );
    let limits = config.limits.clone();
    // #58: token → principal lookup table, keyed by SHA-256(token) so raw
    // tokens never appear in map keys or debug output. The principal id is
    // the rule's explicit `id`, defaulting to its array position (do not
    // reorder [[auth]] rules across a config reload).
    let mut principals = HashMap::new();
    for (i, rule) in config.auth.iter().enumerate() {
        principals.insert(
            jumar_common::token_key(&rule.token),
            Principal {
                id: jumar_common::principal_id(rule, i),
                allowed_hostnames: rule.allowed_hostnames.clone(),
                allowed_tcp_ports: rule.allowed_tcp_ports.clone(),
            },
        );
    }
    // #62: port → listener mode, for registration-time allowlist checks.
    let listener_modes: HashMap<u16, ListenerMode> =
        config.listeners.iter().map(|l| (l.port, l.mode)).collect();
    let shared = Arc::new(Shared {
        routes: Mutex::new(routes),
        principals,
        listener_modes,
        conns: Mutex::new(HashMap::new()),
        control_semaphore: Arc::new(Semaphore::new(limits.max_control_connections)),
        conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip)),
        conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
        control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
        auth_failures: FailureTracker::new(limits.auth_fail_threshold, limits.auth_fail_window()),
        limits,
    });

    info!("jumar-server");
    for l in &config.listeners {
        info!("  listen   : {} ({})", l.bind_addr(), l.mode.as_str());
    }
    info!(
        "  control  : {} (sni-mode listener)",
        format_edge(&control_key)
    );
    for c in &config.certificates {
        info!(
            "  cert     : {} ({})",
            c.zone,
            c.cert_file.as_deref().unwrap_or("?")
        );
    }
    info!("  auth     : {} rule(s)", config.auth.len());

    // Kept as Arc<ServerConfig> (not a prebuilt acceptor): each connection
    // clones the config to wrap the cert resolver with an SniRecorder, so a
    // failed handshake can be logged with the requested SNI (see tls.rs).
    let tls_config = Arc::new(tls_config);

    // #62: one accept loop per configured listener, each dispatching by
    // its fixed mode. Bind failures are fatal (fail fast).
    for l in &config.listeners {
        let addr = l.bind_addr();
        let tcp = TcpListener::bind(&addr).await.unwrap_or_else(|e| {
            error!("cannot bind {addr}: {e}");
            std::process::exit(1);
        });
        let shared = shared.clone();
        let tls_config = tls_config.clone();
        let mode = l.mode;
        let port = l.port;
        tokio::spawn(async move {
            accept_loop(tcp, mode, port, shared, tls_config).await;
        });
    }

    info!("listening.");

    // The accept loops run in their own tasks; park forever. SIGTERM/SIGINT
    // exit directly (#25).
    std::future::pending::<()>().await;
}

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
async fn accept_loop(
    listener: TcpListener,
    mode: ListenerMode,
    port: u16,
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
                if !shared.conn_rate.allow(ip) {
                    warn!("edge {ip}: connection rate limit exceeded");
                    continue;
                }
                // #13: concurrent connection limit per source IP. The guard
                // lives as long as the connection task.
                let Some(guard) = shared.conn_limiter.try_acquire(ip) else {
                    warn!("edge {ip}: concurrent connection limit exceeded");
                    continue;
                };
                // TCP keepalive so silently dead control/data connections
                // are noticed (issue #8). Best effort.
                let keepalive = socket2::TcpKeepalive::new()
                    .with_time(Duration::from_secs(60))
                    .with_interval(Duration::from_secs(15));
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let tls_config = tls_config.clone();
                let shared = shared.clone();
                let handshake_timeout = shared.limits.tls_handshake_timeout();
                tokio::spawn(async move {
                    let _guard = guard;
                    if mode == ListenerMode::Passthrough {
                        edge::handle_passthrough(stream, shared, peer_addr, port).await;
                        return;
                    }
                    // Per-connection acceptor: clone the shared config and
                    // wrap the cert resolver so the requested SNI is recorded
                    // for the failure log below (normalized hostname; see
                    // SniRecorder in tls.rs).
                    let (recorder, sni_log) = SniRecorder::new(tls_config.cert_resolver.clone());
                    let mut conn_config = (*tls_config).clone();
                    conn_config.cert_resolver = Arc::new(recorder);
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(conn_config));
                    // #13: deadline for the TLS handshake itself.
                    let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(e)) => {
                            warn!(
                                "edge {ip}: tls handshake failed: {e}; sni: {}",
                                sni_log.get()
                            );
                            return;
                        }
                        Err(_) => {
                            warn!("edge {ip}: tls handshake timeout; sni: {}", sni_log.get());
                            return;
                        }
                    };
                    // #83: single TLS-terminating mode — SNI routing, no
                    // visitor HTTP parsing on data routes.
                    edge::handle_sni(tls, shared, peer_addr, port).await;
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
