//! jumar server — edge component.
//!
//! Terminates TLS on :443 (one or more wildcard certificates, selected by
//! SNI). The reserved `control_hostname` dispatches to the control channel
//! (HTTP Upgrade + Bearer auth + route headers, see docs/PROTOCOL.md); every
//! other hostname is routed by Host header to the client that registered it,
//! and the request is forwarded raw over that client's yamux connection.

mod acme;

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use std::sync::RwLock;

use jumar_common::{
    host_from_header, host_matches, is_authorized, is_valid_client_label, is_valid_hostname,
    normalize_hostname, validate_pattern, write_frame, AuthRule, ServerConfig, StreamHello,
    CONTROL_PROTOCOL_V1, CONTROL_PROTOCOL_V2,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;
use subtle::ConstantTimeEq;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// One registered route. `owner: None` marks the internal control route —
/// external clients always have `Some(label)`, so it can never be claimed,
/// conflict-matched, or cleaned up by a client. `v2` records which stream
/// frame version this route's connection negotiated.
struct RouteEntry {
    owner: Option<String>,
    dest: Dest,
    v2: bool,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// Where a registered hostname's traffic goes.
enum Dest {
    /// The built-in control channel (the reserved control hostname).
    Control,
    /// A client's yamux connection: open a stream per request.
    Client(mpsc::Sender<OpenRequest>),
}



/// A live control connection (one per authenticated client_id; last wins).
struct ConnHandle {
    #[allow(dead_code)]
    open: mpsc::Sender<OpenRequest>,
    shutdown: Arc<Notify>,
}

struct Shared {
    /// hostname → destination. Pre-seeded with the control hostname.
    routes: Mutex<HashMap<String, RouteEntry>>,
    /// auth rules from config.
    auth: Vec<AuthRule>,
    /// client_id → live control connection (last connection wins per owner).
    conns: Mutex<HashMap<String, ConnHandle>>,
}

// ---------------------------------------------------------------------------
// TLS: certificate selection by SNI
// ---------------------------------------------------------------------------

/// One swappable certificate slot: the ACME renewal task replaces the key
/// in place when a renewal succeeds.
#[derive(Debug)]
struct CertSlot {
    zone: String,
    key: Arc<RwLock<Arc<CertifiedKey>>>,
}

#[derive(Debug)]
struct SniResolver {
    /// Certificate slots; first entry is the default.
    slots: Vec<CertSlot>,
}

impl SniResolver {
    fn new(slots: Vec<CertSlot>) -> Self {
        Self { slots }
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let name = normalize_hostname(sni);
        for slot in &self.slots {
            if host_matches(&slot.zone, &name) {
                return Some(slot.key.read().unwrap().clone());
            }
        }
        // No SNI or no matching zone: serve the default (first) certificate.
        self.slots.first().map(|s| s.key.read().unwrap().clone())
    }
}

fn load_certified_key(cert_file: &str, key_file: &str) -> std::io::Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut BufReader::new(File::open(
        cert_file,
    )?))
    .collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no certificates in {cert_file}"),
        ));
    }
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut BufReader::new(File::open(key_file)?))?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("no private key in {key_file}"),
            )
        })?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("unsupported key: {e}"))
    })?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Pending renewal task: (acme config, zone, resolver slot). Spawned by main
/// only after the TLS config builds successfully, so startup retries never
/// spawn duplicate renewal tasks.
type PendingRenewal = (jumar_common::AcmeConfig, String, Arc<RwLock<Arc<CertifiedKey>>>);

async fn build_tls_config(
    config: &ServerConfig,
) -> std::io::Result<(RustlsConfig, Vec<PendingRenewal>)> {
    let mut slots = Vec::new();
    let mut pending: Vec<PendingRenewal> = Vec::new();
    for c in &config.certificates {
        validate_pattern(&c.zone).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("zone: {e}"))
        })?;
        let key: Arc<RwLock<Arc<CertifiedKey>>> = match (&c.cert_file, &c.key_file, &c.acme) {
            (Some(cf), Some(kf), None) => Arc::new(RwLock::new(load_certified_key(cf, kf)?)),
            (None, None, Some(acme_cfg)) => {
                let (certs, key) = acme::load_or_issue(acme_cfg, &c.zone).await?;
                let ck = acme::certified_key(certs, key)?;
                let slot = Arc::new(RwLock::new(ck));
                pending.push((acme_cfg.clone(), c.zone.clone(), slot.clone()));
                slot
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "certificate {}: set exactly one of cert_file/key_file or acme",
                        c.zone
                    ),
                ))
            }
        };
        slots.push(CertSlot {
            zone: c.zone.clone(),
            key,
        });
    }
    if slots.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no certificates configured",
        ));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = RustlsConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver::new(slots)));
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((tls, pending))
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

fn validate_config(config: &ServerConfig) -> Result<(), String> {
    if config.certificates.is_empty() {
        return Err("at least one [[certificates]] entry is required".into());
    }
    let mut zones = std::collections::HashSet::new();
    for c in &config.certificates {
        validate_pattern(&c.zone)?;
        // With single-level wildcard semantics, two distinct zones can only
        // overlap by being identical — reject duplicate zones (SNI picks
        // the first match, so duplicates would silently shadow).
        if !zones.insert(normalize_hostname(&c.zone)) {
            return Err(format!("duplicate certificate zone {:?}", c.zone));
        }
    }
    let control = normalize_hostname(&config.control_hostname);
    if !is_valid_hostname(&control) {
        return Err(format!("invalid control_hostname {:?}", config.control_hostname));
    }
    if !config
        .certificates
        .iter()
        .any(|c| host_matches(&c.zone, &control))
    {
        return Err(format!(
            "control_hostname {control:?} is not covered by any certificate zone"
        ));
    }
    let mut by_token: HashMap<&str, &Vec<String>> = HashMap::new();
    for rule in &config.auth {
        if rule.token.is_empty() {
            return Err("auth rule with empty token".into());
        }
        if rule.allowed_hostnames.is_empty() {
            return Err("auth rule with no allowed_hostnames".into());
        }
        for p in &rule.allowed_hostnames {
            validate_pattern(p)?;
        }
        // The same token may be shared by several clients, but only with
        // identical grants.
        match by_token.get(rule.token.as_str()) {
            Some(existing) if *existing != &rule.allowed_hostnames => {
                return Err(format!("token used with different allowed_hostnames"));
            }
            Some(_) => {}
            None => {
                by_token.insert(&rule.token, &rule.allowed_hostnames);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Control channel (on :443, via HTTP Upgrade)
// ---------------------------------------------------------------------------

fn header<'h>(headers: &'h [httparse::Header<'h>], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

fn header_all<'h>(headers: &'h [httparse::Header<'h>], name: &str) -> Vec<&'h str> {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .collect()
}

async fn send_401(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, msg: &str) {
    let body = msg.as_bytes();
    let _ = tls
        .write_all(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await;
    let _ = tls.write_all(body).await;
}

/// Handle a request to the reserved control hostname: authenticate via
/// Bearer token, register the X-Jumar-Route headers, answer 101, then run
/// the yamux data plane on the TLS stream.
async fn handle_control(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    headers: &[httparse::Header<'_>],
    shared: Arc<Shared>,
) {
    let peer = tls.get_ref().0.peer_addr().ok().map(|a| a.to_string()).unwrap_or_default();

    let token = header(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let client_id = header(headers, "x-jumar-client").map(str::trim).unwrap_or("");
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
            eprintln!("control {peer}: unsupported protocol version {other:?}");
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
    if rule.is_none() {
        eprintln!("control {peer}: bad or missing bearer token");
        send_401(&mut tls, "unauthorized").await;
        return;
    }
    let rule = rule.unwrap();
    if !is_valid_client_label(client_id) {
        // 400, not 401: the token was fine, the label is malformed/missing.
        let _ = tls
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        eprintln!("control {peer}: missing or invalid x-jumar-client");
        return;
    }
    let client_id = client_id.to_string();

    // Register the requested routes atomically: check + replace-own + insert
    // under one hold of both locks (lock order everywhere: conns → routes),
    // so two racing clients can never both pass a conflict check.
    let route_count = routes.len();
    let shutdown = Arc::new(Notify::new());
    let (out_tx, out_rx) = mpsc::channel::<OpenRequest>(64);
    let mut accepted: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    {
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        // Last connection wins per owner: drop the previous connection and
        // its routes (owner None = control route never matches).
        if let Some(old) = conns.remove(&client_id) {
            old.shutdown.notify_waiters();
        }
        routes_map.retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
        for h in routes {
            let host = normalize_hostname(h);
            if !is_valid_hostname(&host) {
                rejected.push(format!("{h}:invalid_hostname"));
            } else if !is_authorized(&rule.allowed_hostnames, &host) {
                rejected.push(format!("{host}:not_authorized"));
            } else if routes_map.get(&host).is_some_and(|e| {
                // The internal control route has owner None, which never
                // equals an external Some(label) → always a conflict.
                e.owner.as_deref() != Some(client_id.as_str())
            }) {
                rejected.push(format!("{host}:conflict"));
            } else {
                accepted.push(host);
            }
        }
        if !accepted.is_empty() {
            conns.insert(
                client_id.clone(),
                ConnHandle {
                    open: out_tx.clone(),
                    shutdown: shutdown.clone(),
                },
            );
            for host in &accepted {
                routes_map.insert(
                    host.clone(),
                    RouteEntry {
                        owner: Some(client_id.clone()),
                        dest: Dest::Client(out_tx.clone()),
                        v2,
                    },
                );
            }
        }
    }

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
        eprintln!("control {peer}: {client_id:?} rejected all routes ({code}): {rejected:?}");
        return;
    }

    // Answer 101 with the per-route result headers, echoing the negotiated
    // protocol version so the client can verify it.
    let protocol = if v2 { CONTROL_PROTOCOL_V2 } else { CONTROL_PROTOCOL_V1 };
    let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\n");
    resp.push_str(&format!("Upgrade: {protocol}\r\nConnection: Upgrade\r\n"));
    resp.push_str(&format!("X-Jumar-Accepted: {}\r\n", accepted.join(", ")));
    if !rejected.is_empty() {
        resp.push_str(&format!("X-Jumar-Rejected: {}\r\n", rejected.join(", ")));
    }
    resp.push_str("\r\n");
    if tls.write_all(resp.as_bytes()).await.is_err() {
        // Roll back the registration we just made (guarded: a newer
        // connection may already have taken over in the meantime).
        let mut conns = shared.conns.lock().await;
        let still_current = conns
            .get(&client_id)
            .is_some_and(|h| Arc::ptr_eq(&h.shutdown, &shutdown));
        if still_current {
            conns.remove(&client_id);
            drop(conns);
            shared
                .routes
                .lock()
                .await
                .retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
        }
        return;
    }
    eprintln!(
        "control {peer}: {client_id:?} accepted {accepted:?} rejected {rejected:?}"
    );

    // Data plane: yamux over the TLS stream. The server only opens outbound
    // streams (one per incoming request); the client never opens any.
    let conn = yamux::Connection::new(tls.compat(), yamux::Config::default(), yamux::Mode::Server);
    drive_control(conn, out_rx, shutdown.clone(), shared.clone(), client_id.clone(), peer.clone()).await;

    // Only clean up if this connection is still the registered one — a
    // newer connection with the same client label may have replaced it, and
    // its routes must survive.
    let mut conns = shared.conns.lock().await;
    let still_current = conns
        .get(&client_id)
        .is_some_and(|h| Arc::ptr_eq(&h.shutdown, &shutdown));
    if still_current {
        conns.remove(&client_id);
    }
    drop(conns);
    if still_current {
        shared
            .routes
            .lock()
            .await
            .retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
    }
    eprintln!("control {peer}: client {client_id:?} disconnected, routes removed: {still_current}");
}

/// Drive the yamux data plane of one control connection. yamux 0.14 is
/// poll-based: a single poll_fn interleaves poll_new_outbound (pending stream
/// opens) with poll_next_inbound (drives the socket), so only one closure
/// borrows the connection.
async fn drive_control(
    mut conn: yamux::Connection<tokio_util::compat::Compat<tokio_rustls::server::TlsStream<TcpStream>>>,
    mut out_rx: mpsc::Receiver<OpenRequest>,
    shutdown: Arc<Notify>,
    _shared: Arc<Shared>,
    client_id: String,
    peer: String,
) {
    let mut pending_out: VecDeque<OpenRequest> = VecDeque::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.notified() => break,
            req = out_rx.recv() => {
                if let Some(r) = req {
                    pending_out.push_back(r);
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
                        eprintln!("control {peer}: {client_id:?} opened unexpected stream, closing");
                        break;
                    }
                    Some(Err(e)) => {
                        eprintln!("control {peer}: connection error: {e}");
                        break;
                    }
                    None => break,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTPS edge
// ---------------------------------------------------------------------------

async fn handle_https(mut tls: tokio_rustls::server::TlsStream<TcpStream>, shared: Arc<Shared>) {
    let peer = tls.get_ref().0.peer_addr().ok().map(|a| a.to_string()).unwrap_or_default();

    // Read until the end of the HTTP request headers, then route by Host.
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    loop {
        let mut tmp = [0u8; 8192];
        let n = match tokio::time::timeout(HEADER_TIMEOUT, tls.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => return, // client went away, errored, or timed out
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            let _ = tls.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            return;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let host = {
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req.parse(&buf);
        match parsed {
            Ok(_) => header(&headers, "host").map(host_from_header),
            Err(_) => None,
        }
    };
    let Some(host) = host else {
        let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
        return;
    };

    enum Action {
        Control,
        Forward(mpsc::Sender<OpenRequest>, bool),
        NotFound,
    }
    let action = {
        let routes = shared.routes.lock().await;
        match routes.get(&host) {
            Some(RouteEntry { dest: Dest::Control, .. }) => Action::Control,
            Some(RouteEntry { dest: Dest::Client(open), v2, .. }) => {
                Action::Forward(open.clone(), *v2)
            }
            None => Action::NotFound,
        }
    };
    match action {
        Action::Control => {
            handle_control(tls, &headers, shared).await;
        }
        Action::NotFound => {
            eprintln!("https {peer}: no route for {host:?}");
            let body = format!("no route for {host}");
            let _ = tls
                .write_all(
                    format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await;
        }
        Action::Forward(open, v2) => {
            let peer = tls
                .get_ref()
                .0
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default();
            let (resp_tx, resp_rx) = oneshot::channel();
            let opened = open.send(resp_tx).await;
            let mut stream = match opened {
                Ok(()) => match resp_rx.await {
                    Ok(Ok(s)) => s.compat(),
                    _ => {
                        let _ = tls.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        return;
                    }
                },
                Err(_) => {
                    eprintln!("https {peer}: owner of {host:?} is gone");
                    let _ = tls.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }
            };
            // Stream-open frame: v2 carries the visitor address (server-
            // authoritative) for PROXY protocol / XFF at the client; v1
            // keeps the legacy hostname-only frame for 0.1.x clients.
            let frame_sent = if v2 {
                write_frame(
                    &mut stream,
                    &StreamHello {
                        hostname: host.clone(),
                        peer,
                    },
                )
                .await
            } else {
                write_frame(&mut stream, &host).await
            };
            if frame_sent.is_err() {
                return;
            }
            // Forward the bytes we already read (request line + headers +
            // any body bytes), then pipe both directions.
            if stream.write_all(&buf).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut stream).await;
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "server.toml".to_string());

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("cannot read config {path}: {e}");
        std::process::exit(1);
    });
    let config: ServerConfig = toml::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    });
    if let Err(e) = validate_config(&config) {
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    }

    // instant-acme's HTTP client needs a process-level CryptoProvider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // ACME issuance can fail transiently (CA not reachable yet at startup);
    // retry with backoff before giving up.
    let mut tls_config = None;
    let mut pending_renewals: Vec<PendingRenewal> = Vec::new();
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok((c, pending)) => {
                tls_config = Some(c);
                pending_renewals = pending;
                break;
            }
            Err(e) => {
                eprintln!("cannot load certificates (attempt {attempt}/30): {e}");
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

    let control = normalize_hostname(&config.control_hostname);
    let mut routes = HashMap::new();
    routes.insert(
        control.clone(),
        RouteEntry {
            owner: None, // internal control route — unclaimable by clients
            dest: Dest::Control,
            v2: false,   // unused for the control destination
        },
    );
    let shared = Arc::new(Shared {
        routes: Mutex::new(routes),
        auth: config.auth.clone(),
        conns: Mutex::new(HashMap::new()),
    });

    println!("jumar-server");
    println!("  https    : {}", config.https_addr);
    println!("  control  : {control} (on the HTTPS port)");
    for c in &config.certificates {
        let source = match (&c.cert_file, &c.acme) {
            (Some(f), _) => f.clone(),
            (None, Some(_)) => "acme".to_string(),
            _ => "?".to_string(),
        };
        println!("  cert     : {} ({})", c.zone, source);
    }
    println!("  auth     : {} rule(s)", config.auth.len());

    let https_listener = TcpListener::bind(&config.https_addr).await.unwrap_or_else(|e| {
        eprintln!("cannot bind https {}: {e}", config.https_addr);
        std::process::exit(1);
    });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    println!("listening.");
    loop {
        match https_listener.accept().await {
            Ok((stream, _)) => {
                // TCP keepalive so silently dead control/data connections
                // are noticed (issue #8). Best effort.
                let keepalive = socket2::TcpKeepalive::new()
                    .with_time(Duration::from_secs(60))
                    .with_interval(Duration::from_secs(15));
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let acceptor = acceptor.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls) => handle_https(tls, shared).await,
                        Err(e) => eprintln!("tls handshake failed: {e}"),
                    }
                });
            }
            Err(e) => eprintln!("accept failed: {e}"),
        }
    }
}
