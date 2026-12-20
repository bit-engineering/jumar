//! jumar server — edge component.
//!
//! Terminates TLS on :443 (one or more wildcard certificates, selected by
//! SNI). The reserved `control_hostname` dispatches to the control channel
//! (HTTP Upgrade + Bearer auth + route headers, see docs/PROTOCOL.md); every
//! other hostname is routed by Host header to the client that registered it,
//! and the request is forwarded raw over that client's yamux connection.

mod acme;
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
use http::{header, header_all, send_401, send_simple};
use jumar_common::{
    is_valid_client_label, normalize_hostname, ServerConfig, CONTROL_PROTOCOL_V1,
    CONTROL_PROTOCOL_V2,
};
use limits::{ConnLimiter, FailureTracker, RateLimiter};
use state::{ClientDest, ConnHandle, Dest, OpenRequest, RouteEntry, Shared};
use subtle::ConstantTimeEq;
use tls::{build_tls_config, spawn_pem_watcher, PendingReload, PendingRenewal};
use tokio_util::compat::TokioAsyncReadCompatExt;

// ---------------------------------------------------------------------------
// Control channel (on :443, via HTTP Upgrade)
// ---------------------------------------------------------------------------

/// Handle a request to the reserved control hostname: authenticate via
/// Bearer token, register the X-Jumar-Route headers, answer 101, then run
/// the yamux data plane on the TLS stream.
async fn handle_control(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    headers: &[httparse::Header<'_>],
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
) {
    // #16: canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs and in the
    // StreamHello frame's visitor address.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();
    let ip = peer_addr.ip();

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
    let routes: Vec<&str> = header_all(headers, "x-jumar-route");

    // Protocol version negotiation (rolling upgrades from 0.1.x clients):
    // v1 clients get the legacy hostname-only stream frame, v2 clients get
    // StreamHello objects with the visitor address.
    let v2 = match header(headers, "upgrade") {
        Some(CONTROL_PROTOCOL_V2) => true,
        Some(CONTROL_PROTOCOL_V1) => false,
        other => {
            let _ = tls
                .write_all(
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\nX-Jumar-Error: unsupported protocol version {:?}\r\n\r\n",
                        other
                    )
                    .as_bytes(),
                )
                .await;
            warn!("control {peer}: unsupported protocol version {other:?}");
            return;
        }
    };

    // Authenticate: the token alone identifies the auth rule (constant-time).
    let rule = token.and_then(|t| {
        shared
            .auth
            .iter()
            .find(|r| r.token.as_bytes().ct_eq(t.as_bytes()).unwrap_u8() == 1)
    });
    let Some(rule) = rule else {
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

    // Register the requested routes atomically: check + replace-own + insert
    // under one hold of both locks (lock order everywhere: conns → routes),
    // so two racing clients can never both pass a conflict check.
    let route_count = routes.len();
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
            &rule.allowed_hostnames,
            &client_id,
            &routes,
            ConnHandle {
                shutdown: shutdown.clone(),
                streams: streams.clone(),
            },
            ClientDest {
                open: out_tx.clone(),
                streams: streams.clone(),
                v2,
            },
        )
    };
    if let Some(old) = registration.evicted {
        // #6: soft-drain — new requests already route to the new
        // connection; let the old one's in-flight streams finish first.
        spawn_drain(old, shared.limits.max_streams_per_client);
    }
    let accepted = registration.accepted;
    let rejected = registration.rejected;

    // No acceptable routes → fail the handshake instead of upgrading into a
    // dead tunnel: 400 if no routes were requested, 403 if all were rejected.
    if accepted.is_empty() {
        let (code, _reason) = if route_count == 0 {
            ("400 Bad Request", "no X-Jumar-Route headers")
        } else {
            ("403 Forbidden", "all routes rejected")
        };
        let mut resp = format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n");
        if !rejected.is_empty() {
            resp.push_str(&format!("X-Jumar-Rejected: {}\r\n", rejected.join(", ")));
        }
        resp.push_str("\r\n");
        let _ = tls.write_all(resp.as_bytes()).await;
        warn!("control {peer}: {client_id:?} rejected all routes ({code}): {rejected:?}");
        return;
    }

    // Answer 101 with the per-route result headers, echoing the negotiated
    // protocol version so the client can verify it.
    let protocol = if v2 {
        CONTROL_PROTOCOL_V2
    } else {
        CONTROL_PROTOCOL_V1
    };
    let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\n");
    resp.push_str(&format!("Upgrade: {protocol}\r\nConnection: Upgrade\r\n"));
    resp.push_str(&format!("X-Jumar-Accepted: {}\r\n", accepted.join(", ")));
    if !rejected.is_empty() {
        resp.push_str(&format!("X-Jumar-Rejected: {}\r\n", rejected.join(", ")));
    }
    resp.push_str("\r\n");
    if tls.write_all(resp.as_bytes()).await.is_err() {
        // Roll back the registration we just made (guarded inside:
        // a newer connection may already have taken over in the meantime).
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        register::unregister_if_current(&mut conns, &mut routes_map, &client_id, &shutdown);
        return;
    }
    info!("control {peer}: {client_id:?} accepted {accepted:?} rejected {rejected:?}");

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
        register::unregister_if_current(&mut conns, &mut routes_map, &client_id, &shutdown)
    };
    warn!("control {peer}: client {client_id:?} disconnected, routes removed: {still_current}");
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
    // Process-level rustls provider (ring) — needed by the TLS stack, by
    // instant-acme, and by ureq for the self-update download (#38).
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
        error!("{e}");
        std::process::exit(1);
    });
    if let Err(e) = validate_config(&config) {
        error!("invalid config {path}: {e}");
        std::process::exit(1);
    }

    // #4: structured logging — installed once the config is known.
    jumar_common::logging::init(&config.log);

    // #55/#56: native ACME is deprecated and will be removed in 0.3.0.
    // The config keeps working until then; the warning points to the
    // replacement path (external ACME client writing PEM files, which the
    // file watcher reloads at runtime).
    if config.certificates.iter().any(|c| c.acme.is_some()) {
        warn!("WARNING: native ACME ([certificates.acme] / dns_command hook) is deprecated and will be removed in the 0.3.0 release");
        warn!("WARNING: use an external ACME client (acme.sh, lego, certbot) writing PEM files — cert_file/key_file certificates are reloaded automatically at runtime");
    }

    // #25/#35: graceful shutdown on SIGTERM/SIGINT — installed early,
    // before the ACME retry loop, so docker stop does not wait out the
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

    // ACME issuance can fail transiently (CA not reachable yet at startup);
    // retry with backoff before giving up.
    let mut tls_config = None;
    let mut pending_renewals: Vec<PendingRenewal> = Vec::new();
    let mut pending_reloads: Vec<PendingReload> = Vec::new();
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok((c, pending, reloads)) => {
                tls_config = Some(c);
                pending_renewals = pending;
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
    // Spawn renewal tasks exactly once, after startup succeeded.
    for (acme_cfg, zone, slot) in pending_renewals {
        acme::spawn_renewal(acme_cfg, zone, slot);
    }
    // #55: watch PEM certificate files so externally renewed certificates
    // are picked up without a restart.
    let _ = spawn_pem_watcher(pending_reloads);

    let control = normalize_hostname(&config.control_hostname);
    let mut routes = HashMap::new();
    routes.insert(
        control.clone(),
        RouteEntry {
            owner: None, // internal control route — unclaimable by clients
            dest: Dest::Control,
        },
    );
    let limits = config.limits.clone();
    let shared = Arc::new(Shared {
        routes: Mutex::new(routes),
        auth: config.auth.clone(),
        conns: Mutex::new(HashMap::new()),
        conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip)),
        conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
        control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
        auth_failures: FailureTracker::new(limits.auth_fail_threshold, limits.auth_fail_window()),
        limits,
    });

    info!("jumar-server");
    info!("  https    : {}", config.https_addr);
    info!("  control  : {control} (on the HTTPS port)");
    for c in &config.certificates {
        let source = match (&c.cert_file, &c.acme) {
            (Some(f), _) => f.clone(),
            (None, Some(_)) => "acme".to_string(),
            _ => "?".to_string(),
        };
        info!("  cert     : {} ({})", c.zone, source);
    }
    info!("  auth     : {} rule(s)", config.auth.len());

    let https_listener = TcpListener::bind(&config.https_addr)
        .await
        .unwrap_or_else(|e| {
            error!("cannot bind https {}: {e}", config.https_addr);
            std::process::exit(1);
        });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    info!("listening.");

    loop {
        match https_listener.accept().await {
            Ok((stream, peer_addr)) => {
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
                let acceptor = acceptor.clone();
                let shared = shared.clone();
                let handshake_timeout = shared.limits.tls_handshake_timeout();
                tokio::spawn(async move {
                    let _guard = guard;
                    // #13: deadline for the TLS handshake itself.
                    match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => edge::handle_https(tls, shared, peer_addr).await,
                        Ok(Err(e)) => warn!("tls handshake failed: {e}"),
                        Err(_) => warn!("edge {ip}: tls handshake timeout"),
                    }
                });
            }
            Err(e) => warn!("accept failed: {e}"),
        }
    }
}
