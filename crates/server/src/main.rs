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
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::RwLock;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, Notify, Semaphore};

use jumar_common::{
    host_from_header, host_matches, is_authorized, is_valid_client_label, is_valid_hostname,
    normalize_hostname, validate_pattern, write_frame, AuthRule, LimitsConfig, ServerConfig,
    StreamHello, CONTROL_PROTOCOL_V1, CONTROL_PROTOCOL_V2,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;
use subtle::ConstantTimeEq;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Upper bound for per-IP tracker maps (rate buckets, failure windows) so a
/// botnet cannot grow memory without bound. Cleared wholesale when exceeded:
/// a brief, one-time reset of limits is acceptable at that scale.
const MAX_TRACKED_IPS: usize = 10_000;
/// One registered route. `owner: None` marks the internal control route —
/// external clients always own routes under `Some(label)`, so the control
/// route can never match an external owner — conflict-matched, or cleaned
/// up by a client.
struct RouteEntry {
    owner: Option<String>,
    dest: Dest,
}

/// Where a registered hostname's traffic goes.
enum Dest {
    /// The built-in control channel (the reserved control hostname).
    Control,
    /// A client's yamux connection: open a stream per incoming request.
    Client(ClientDest),
}

/// A client connection as a routing destination. `v2` records which stream
/// frame version the connection negotiated; `streams` bounds the number of
/// concurrent request streams (issue #13).
#[derive(Clone)]
struct ClientDest {
    open: mpsc::Sender<OpenRequest>,
    streams: Arc<Semaphore>,
    v2: bool,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

// ---------------------------------------------------------------------------
// Edge limiters (issues #13, #3, #5)
// ---------------------------------------------------------------------------

/// Per-source-IP concurrent connection limit. The guard decrements on drop,
/// so a connection slot is held for exactly the connection's lifetime.
struct ConnLimiter {
    max: usize,
    counts: std::sync::Mutex<HashMap<IpAddr, usize>>,
}

struct ConnGuard {
    ip: IpAddr,
    limiter: Arc<ConnLimiter>,
}

impl ConnLimiter {
    fn new(max: usize) -> Self {
        Self {
            max,
            counts: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut counts = self.counts.lock().unwrap();
        let c = counts.entry(ip).or_insert(0);
        if *c >= self.max {
            return None;
        }
        *c += 1;
        Some(ConnGuard {
            ip,
            limiter: Arc::clone(self),
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut counts = self.limiter.counts.lock().unwrap();
        if let Some(c) = counts.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Per-source-IP token bucket. `burst` is ten seconds of rate (min 5), so
/// short legitimate bursts (a browser opening connections, a stack
/// restarting) pass while sustained floods are held to the configured rate.
struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: std::sync::Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    fn new(rate_per_sec: f64) -> Self {
        Self {
            rate_per_sec,
            burst: (rate_per_sec * 10.0).max(5.0),
            buckets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() > MAX_TRACKED_IPS {
            buckets.clear();
        }
        let b = buckets.entry(ip).or_insert_with(|| Bucket {
            tokens: self.burst,
            last: Instant::now(),
        });
        let now = Instant::now();
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * self.rate_per_sec)
            .min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source-IP bad-token failure counter over a fixed window (issue #5).
/// Over the threshold, bad-token handshakes get 429 instead of 401; valid
/// tokens are never affected (a successful auth resets the counter).
struct FailureTracker {
    threshold: u32,
    window: Duration,
    inner: std::sync::Mutex<HashMap<IpAddr, FailWindow>>,
}

struct FailWindow {
    count: u32,
    start: Instant,
}

impl FailureTracker {
    fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold,
            window,
            inner: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Record a failure; returns true when the IP is over the threshold.
    fn record(&self, ip: IpAddr) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.len() > MAX_TRACKED_IPS {
            inner.clear();
        }
        let w = inner.entry(ip).or_insert_with(|| FailWindow {
            count: 0,
            start: Instant::now(),
        });
        if w.start.elapsed() > self.window {
            w.count = 0;
            w.start = Instant::now();
        }
        w.count += 1;
        w.count > self.threshold
    }

    fn reset(&self, ip: IpAddr) {
        self.inner.lock().unwrap().remove(&ip);
    }
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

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
    /// Edge hardening limits and their per-IP trackers.
    limits: LimitsConfig,
    conn_limiter: Arc<ConnLimiter>,
    conn_rate: RateLimiter,
    control_rate: RateLimiter,
    auth_failures: FailureTracker,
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
    let certs: Vec<CertificateDer> =
        rustls_pemfile::certs(&mut BufReader::new(File::open(cert_file)?))
            .collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no certificates in {cert_file}"),
        ));
    }
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut BufReader::new(File::open(
        key_file,
    )?))?
    .ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no private key in {key_file}"),
        )
    })?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported key: {e}"),
        )
    })?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Pending renewal task: (acme config, zone, resolver slot). Spawned by main
/// only after the TLS config builds successfully, so startup retries never
/// spawn duplicate renewal tasks.
type PendingRenewal = (
    jumar_common::AcmeConfig,
    String,
    Arc<RwLock<Arc<CertifiedKey>>>,
);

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
        return Err(format!(
            "invalid control_hostname {:?}",
            config.control_hostname
        ));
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
        // #31: short tokens are brute-forceable within the rate limits.
        if rule.token.len() < 32 {
            return Err(format!(
                "auth rule token too short ({} chars, minimum 32)",
                rule.token.len()
            ));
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
                return Err("token used with different allowed_hostnames".to_string());
            }
            Some(_) => {}
            None => {
                by_token.insert(&rule.token, &rule.allowed_hostnames);
            }
        }
    }
    // Limits of zero would lock the edge down completely — reject them as
    // config errors instead of silently bricking the server.
    let l = &config.limits;
    for (name, v) in [
        ("header_timeout_secs", l.header_timeout_secs),
        ("tls_handshake_timeout_secs", l.tls_handshake_timeout_secs),
        ("auth_fail_window_secs", l.auth_fail_window_secs),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
        }
    }
    for (name, v) in [
        ("max_connections_per_ip", l.max_connections_per_ip),
        ("max_streams_per_client", l.max_streams_per_client),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
        }
    }
    for (name, v) in [
        ("control_rate_per_min", l.control_rate_per_min),
        ("conn_rate_per_sec", l.conn_rate_per_sec),
        ("auth_fail_threshold", l.auth_fail_threshold),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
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

/// Minimal error response with optional extra headers (e.g. Retry-After).
async fn send_simple(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    status: &str,
    extra_headers: &str,
) {
    let _ = tls
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
}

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
        eprintln!("control {peer}: handshake rate limit exceeded");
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
        // #5: count bad-token failures per source IP; over the threshold
        // the response changes from 401 to 429. Valid tokens are unaffected.
        if shared.auth_failures.record(ip) {
            eprintln!("control {peer}: bad token, over failure threshold -> 429");
            send_simple(&mut tls, "429 Too Many Requests", "Retry-After: 60\r\n").await;
        } else {
            eprintln!("control {peer}: bad or missing bearer token");
            send_401(&mut tls, "unauthorized").await;
        }
        return;
    }
    let rule = rule.unwrap();
    // Auth succeeded: reset the failure counter for this source IP.
    shared.auth_failures.reset(ip);
    if !is_valid_client_label(client_id) {
        // 400, not 401: the token was fine, the label is malformed/missing.
        let _ = tls
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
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
    // #13: bounds concurrent request streams on this connection.
    let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client));
    let mut accepted: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    {
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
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
        // #14: evict the previous connection of this label only when this
        // handshake actually accepted routes. A rejected handshake (403) or
        // one without routes (400) must not disturb the current owner —
        // otherwise any valid token could DoS any client by name.
        if !accepted.is_empty() {
            // ── LAST ONE WINS — this is by design, not a bug ────────────
            // Route ownership is the client-chosen X-Jumar-Client label,
            // NOT the token. A new connection with the same label replaces
            // the previous connection and ALL of its routes. This is what
            // makes reconnects and route changes work with zero server-side
            // configuration: a stack simply dials again with its label and
            // its (possibly new) route set.
            //
            // Accepted tradeoff (documented in docs/THREAT-MODEL.md): any
            // token that can register at least one hostname can evict ANY
            // label by naming it — eviction removes all of that label's
            // routes, including ones the attacker's token does not grant.
            // Tokens are therefore trusted operators, not isolated
            // principals. Binding ownership to (auth rule, label) would
            // isolate tokens from each other; deliberately not done (KISS).
            // A handshake that accepts no route never evicts (#14).
            // Drop the previous connection and its routes (owner None =
            // the internal control route never matches an external label).
            if let Some(old) = conns.remove(&client_id) {
                // #23: notify_one stores a permit when no one is waiting,
                // so the shutdown signal cannot be lost between the
                // driver's select iterations (notify_waiters could be).
                old.shutdown.notify_one();
            }
            routes_map.retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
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
                        dest: Dest::Client(ClientDest {
                            open: out_tx.clone(),
                            streams: streams.clone(),
                            v2,
                        }),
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
        // Roll back the registration we just made (guarded: a newer
        // connection may already have taken over in the meantime).
        let mut conns = shared.conns.lock().await;
        let still_current = conns
            .get(&client_id)
            .is_some_and(|h| Arc::ptr_eq(&h.shutdown, &shutdown));
        if still_current {
            conns.remove(&client_id);
            // #17: purge routes while still holding conns (lock order
            // conns → routes) — a reconnect registering in between must
            // not lose its fresh routes.
            shared
                .routes
                .lock()
                .await
                .retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
        }
        return;
    }
    eprintln!("control {peer}: {client_id:?} accepted {accepted:?} rejected {rejected:?}");

    // Data plane: yamux over the TLS stream. The server only opens outbound
    // streams (one per incoming request); the client never opens any.
    let conn = yamux::Connection::new(tls.compat(), yamux::Config::default(), yamux::Mode::Server);
    drive_control(
        conn,
        out_rx,
        shutdown.clone(),
        shared.clone(),
        client_id.clone(),
        peer.clone(),
    )
    .await;

    // Only clean up if this connection is still the registered one — a
    // newer connection with the same client label may have replaced it, and
    // its routes must survive.
    let mut conns = shared.conns.lock().await;
    let still_current = conns
        .get(&client_id)
        .is_some_and(|h| Arc::ptr_eq(&h.shutdown, &shutdown));
    if still_current {
        conns.remove(&client_id);
        // #17: purge routes under the same lock hold (lock order
        // conns → routes), so a reconnect cannot register in between and
        // then have its fresh routes deleted by this cleanup.
        shared
            .routes
            .lock()
            .await
            .retain(|_, e| e.owner.as_deref() != Some(client_id.as_str()));
    }
    drop(conns);
    eprintln!("control {peer}: client {client_id:?} disconnected, routes removed: {still_current}");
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

async fn handle_https(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
) {
    // #16: canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs and in the
    // StreamHello frame's visitor address.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();

    // Read until the end of the HTTP request headers, then route by Host.
    // #13: the per-read timeout is bounded by one total deadline, so a
    // slowloris drip-feeding bytes cannot hold the connection open forever.
    let deadline = Instant::now() + shared.limits.header_timeout();
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    loop {
        let mut tmp = [0u8; 8192];
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            eprintln!("https {peer}: total header deadline exceeded");
            return;
        }
        let n = match tokio::time::timeout(remaining, tls.read(&mut tmp)).await {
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
        let _ = tls
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    };

    enum Action {
        Control,
        Forward(ClientDest),
        NotFound,
    }
    let action = {
        let routes = shared.routes.lock().await;
        match routes.get(&host) {
            Some(RouteEntry {
                dest: Dest::Control,
                ..
            }) => Action::Control,
            Some(RouteEntry {
                dest: Dest::Client(c),
                ..
            }) => Action::Forward(c.clone()),
            None => Action::NotFound,
        }
    };
    match action {
        Action::Control => {
            handle_control(tls, &headers, shared, peer_addr).await;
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
        Action::Forward(dest) => {
            // #13: bound concurrent streams per client connection; a visitor
            // opening idle connections must not exhaust a stack's streams.
            let Ok(_permit) = dest.streams.clone().try_acquire_owned() else {
                eprintln!("https {peer}: stream limit reached for {host:?}");
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            };
            let (resp_tx, resp_rx) = oneshot::channel();
            let opened = dest.open.send(resp_tx).await;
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
            let frame_sent = if dest.v2 {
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
    // Process-level rustls provider (ring) — needed by the TLS stack, by
    // instant-acme, and by ureq for the self-update download (#38).
    // Must be installed before any TLS use, including the flags below.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--version") {
        println!("jumar-server {}", jumar_common::VERSION);
        return;
    }
    if arg.as_deref() == Some("--self-update") {
        match jumar_common::self_update::self_update("jumar-server") {
            Ok(jumar_common::self_update::UpdateOutcome::AlreadyLatest) => println!(
                "jumar-server {} is already the latest release",
                jumar_common::VERSION
            ),
            Ok(jumar_common::self_update::UpdateOutcome::Updated { from, to }) => {
                println!("updated jumar-server {from} -> {to}; restart to run the new version")
            }
            Err(e) => {
                eprintln!("self-update failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let path = arg.unwrap_or_else(|| "server.toml".to_string());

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
            _ = term.recv() => eprintln!("SIGTERM received, shutting down"),
            _ = int.recv() => eprintln!("SIGINT received, shutting down"),
        }
        std::process::exit(0);
    });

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

    let https_listener = TcpListener::bind(&config.https_addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("cannot bind https {}: {e}", config.https_addr);
            std::process::exit(1);
        });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    println!("listening.");

    loop {
        match https_listener.accept().await {
            Ok((stream, peer_addr)) => {
                let ip = peer_addr.ip();
                // #3: connection-rate limit per source IP — before TLS, the
                // most expensive part. Excess connections are dropped.
                if !shared.conn_rate.allow(ip) {
                    eprintln!("edge {ip}: connection rate limit exceeded");
                    continue;
                }
                // #13: concurrent connection limit per source IP. The guard
                // lives as long as the connection task.
                let Some(guard) = shared.conn_limiter.try_acquire(ip) else {
                    eprintln!("edge {ip}: concurrent connection limit exceeded");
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
                        Ok(Ok(tls)) => handle_https(tls, shared, peer_addr).await,
                        Ok(Err(e)) => eprintln!("tls handshake failed: {e}"),
                        Err(_) => eprintln!("edge {ip}: tls handshake timeout"),
                    }
                });
            }
            Err(e) => eprintln!("accept failed: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(octet: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, octet])
    }

    #[test]
    fn conn_limiter_bounds_concurrent_connections_per_ip() {
        let limiter = Arc::new(ConnLimiter::new(2));
        let g1 = limiter.try_acquire(ip(1)).unwrap();
        let g2 = limiter.try_acquire(ip(1)).unwrap();
        assert!(
            limiter.try_acquire(ip(1)).is_none(),
            "third concurrent conn refused"
        );
        // A different IP is unaffected.
        assert!(limiter.try_acquire(ip(2)).is_some());
        // Dropping a guard frees the slot.
        drop(g1);
        assert!(limiter.try_acquire(ip(1)).is_some());
        drop(g2);
    }

    #[test]
    fn conn_limiter_removes_empty_entries() {
        let limiter = Arc::new(ConnLimiter::new(1));
        let g = limiter.try_acquire(ip(1)).unwrap();
        drop(g);
        assert!(limiter.counts.lock().unwrap().is_empty());
    }

    #[test]
    fn rate_limiter_allows_burst_then_throttles() {
        // 0.1 tokens/sec -> burst = max(5, 0.1*10) = 5.
        let limiter = RateLimiter::new(0.1);
        for _ in 0..5 {
            assert!(limiter.allow(ip(1)), "burst token should be available");
        }
        assert!(!limiter.allow(ip(1)), "burst exhausted -> throttled");
        // Another IP has its own bucket.
        assert!(limiter.allow(ip(2)));
    }

    #[test]
    fn rate_limiter_refills_over_time() {
        // 1 token/sec -> burst = max(5, 1*10) = 10.
        let limiter = RateLimiter::new(1.0);
        for _ in 0..10 {
            assert!(limiter.allow(ip(1)));
        }
        assert!(!limiter.allow(ip(1)));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(limiter.allow(ip(1)), "one token refilled after ~1s");
        assert!(!limiter.allow(ip(1)));
    }

    #[test]
    fn failure_tracker_thresholds_and_resets() {
        let tracker = FailureTracker::new(2, Duration::from_secs(60));
        assert!(!tracker.record(ip(1)), "failure 1: under threshold");
        assert!(!tracker.record(ip(1)), "failure 2: at threshold, still 401");
        assert!(tracker.record(ip(1)), "failure 3: over threshold -> 429");
        assert!(tracker.record(ip(1)), "further failures stay over");
        // A successful auth resets the counter.
        tracker.reset(ip(1));
        assert!(!tracker.record(ip(1)));
        // Other IPs are unaffected.
        assert!(!tracker.record(ip(2)));
    }

    #[test]
    fn failure_tracker_window_expires() {
        let tracker = FailureTracker::new(1, Duration::from_millis(50));
        assert!(!tracker.record(ip(1)));
        assert!(tracker.record(ip(1)));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!tracker.record(ip(1)), "window expired -> counter reset");
    }
}
