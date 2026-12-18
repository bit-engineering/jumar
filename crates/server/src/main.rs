//! jumar server — edge component.
//!
//! Terminates TLS (one or more wildcard certificates, selected by SNI),
//! accepts outbound control connections from clients, keeps the routing
//! table (hostname → client) and forwards HTTP requests over the client's
//! multiplexed connection. See docs/ARCHITECTURE.md and docs/PROTOCOL.md.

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
    host_from_header, host_matches, is_authorized, is_valid_hostname, normalize_hostname,
    read_frame, validate_pattern, write_frame, ClientCredential, ControlMessage,
    RejectedRoute, ServerConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;
use subtle::ConstantTimeEq;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// One registered route: which client owns it and how to reach that client.
struct RouteEntry {
    owner: String,
    open: mpsc::Sender<OpenRequest>,
}

/// A live control connection of a client.
struct ConnHandle {
    #[allow(dead_code)]
    open: mpsc::Sender<OpenRequest>,
    shutdown: Arc<Notify>,
}

struct Shared {
    /// hostname → owning client connection.
    routes: Mutex<HashMap<String, RouteEntry>>,
    /// client_id → credential (token + allowed hostnames).
    creds: HashMap<String, ClientCredential>,
    /// client_id → live control connection (last connection wins).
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

async fn build_tls_config(config: &ServerConfig) -> std::io::Result<RustlsConfig> {
    let mut slots = Vec::new();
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
                acme::spawn_renewal(acme_cfg.clone(), c.zone.clone(), slot.clone());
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
    Ok(tls)
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

fn validate_config(config: &ServerConfig) -> Result<(), String> {
    if config.certificates.is_empty() {
        return Err("at least one [[certificates]] entry is required".into());
    }
    for c in &config.certificates {
        validate_pattern(&c.zone)?;
    }
    let mut ids = std::collections::HashSet::new();
    for c in &config.clients {
        if !ids.insert(&c.client_id) {
            return Err(format!("duplicate client_id {:?}", c.client_id));
        }
        if c.token.is_empty() {
            return Err(format!("client {:?} has an empty token", c.client_id));
        }
        if c.allowed_hostnames.is_empty() {
            return Err(format!(
                "client {:?} has no allowed_hostnames — it could register nothing",
                c.client_id
            ));
        }
        for p in &c.allowed_hostnames {
            validate_pattern(p)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Control connection (client → server)
// ---------------------------------------------------------------------------

async fn handle_control(stream: TcpStream, shared: Arc<Shared>) {
    let peer = stream.peer_addr().ok().map(|a| a.to_string()).unwrap_or_default();
    let conn = yamux::Connection::new(
        stream.compat(),
        yamux::Config::default(),
        yamux::Mode::Server,
    );
    // Outbound stream opens are requested by the HTTPS handlers through this
    // channel; the driver task below performs them on the connection.
    let (out_tx, out_rx) = mpsc::channel::<OpenRequest>(64);

    let shutdown = Arc::new(Notify::new());
    let client = drive_control(conn, out_rx, out_tx.clone(), shutdown.clone(), shared.clone(), peer.clone()).await;

    // Connection ended (or was replaced): remove its registration and routes.
    if let Some((client_id, _)) = &client {
        let mut conns = shared.conns.lock().await;
        if conns.get(client_id).is_some_and(|h| Arc::ptr_eq(&h.shutdown, &shutdown)) {
            conns.remove(client_id);
        }
        drop(conns);
        shared.routes.lock().await.retain(|_, e| e.owner != *client_id);
        eprintln!("control {peer}: client {client_id:?} disconnected, routes removed");
    }
}

/// Drive one yamux connection: accept the control stream, authenticate,
/// serve registrations, and open outbound streams on request.
///
/// yamux 0.14 is poll-based: the connection must be polled continuously to
/// move bytes. A single `poll_fn` interleaves `poll_new_outbound` (pending
/// stream opens) with `poll_next_inbound` (drives the socket and delivers
/// inbound streams), so the one closure borrowing `conn` is the only one.
/// Returns the authenticated client on clean shutdown.
async fn drive_control(
    mut conn: yamux::Connection<tokio_util::compat::Compat<TcpStream>>,
    mut out_rx: mpsc::Receiver<OpenRequest>,
    out_tx: mpsc::Sender<OpenRequest>,
    shutdown: Arc<Notify>,
    shared: Arc<Shared>,
    peer: String,
) -> Option<(String, Vec<String>)> {
    let mut ctrl: Option<tokio_util::compat::Compat<yamux::Stream>> = None;
    let mut client: Option<(String, Vec<String>)> = None;
    let mut pending_out: VecDeque<OpenRequest> = VecDeque::new();
    // The client must authenticate within HELLO_TIMEOUT of connecting.
    let auth_deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;

    loop {
        if client.is_none() && tokio::time::Instant::now() > auth_deadline {
            eprintln!("control {peer}: no authenticated hello within {HELLO_TIMEOUT:?}");
            break;
        }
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
                    Some(Ok(s)) => {
                        if ctrl.is_none() {
                            ctrl = Some(s.compat());
                        } else {
                            // Clients only ever open the control stream.
                            eprintln!("control {peer}: unexpected extra stream, closing");
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        eprintln!("control {peer}: connection error: {e}");
                        break;
                    }
                    None => break,
                }
            }
            msg = async {
                match &mut ctrl {
                    Some(c) => read_frame::<_, ControlMessage>(c).await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(c) = &mut ctrl else { break };
                match msg {
                    Ok(ControlMessage::Hello { client_id, token }) if client.is_none() => {
                        let Some(cred) = shared.creds.get(&client_id) else {
                            let _ = write_frame(c, &ControlMessage::Error { reason: "auth_failed".into() }).await;
                            eprintln!("control {peer}: unknown client_id {client_id:?}");
                            break;
                        };
                        // Constant-time token comparison.
                        if cred.token.as_bytes().ct_eq(token.as_bytes()).unwrap_u8() != 1 {
                            let _ = write_frame(c, &ControlMessage::Error { reason: "auth_failed".into() }).await;
                            eprintln!("control {peer}: bad token for client_id {client_id:?}");
                            break;
                        }
                        let _ = write_frame(c, &ControlMessage::HelloAck).await;
                        eprintln!("control {peer}: client {client_id:?} authenticated");

                        // Last connection wins: drop the previous connection and its routes.
                        {
                            let mut conns = shared.conns.lock().await;
                            if let Some(old) = conns.remove(&client_id) {
                                old.shutdown.notify_waiters();
                            }
                            let mut routes = shared.routes.lock().await;
                            routes.retain(|_, e| e.owner != client_id);
                        }
                        shared.conns.lock().await.insert(
                            client_id.clone(),
                            ConnHandle { open: out_tx.clone(), shutdown: shutdown.clone() },
                        );
                        client = Some((client_id, cred.allowed_hostnames.clone()));
                    }
                    Ok(ControlMessage::Register { hostnames }) => {
                        let Some((client_id, allowed)) = &client else {
                            let _ = write_frame(c, &ControlMessage::Error { reason: "not_authenticated".into() }).await;
                            break;
                        };
                        let mut routes = shared.routes.lock().await;
                        let mut accepted = Vec::new();
                        let mut rejected = Vec::new();
                        for h in hostnames {
                            let host = normalize_hostname(&h);
                            if !is_valid_hostname(&host) {
                                rejected.push(RejectedRoute { hostname: h, reason: "invalid_hostname".into() });
                            } else if !is_authorized(allowed, &host) {
                                rejected.push(RejectedRoute { hostname: host, reason: "not_authorized".into() });
                            } else if routes.get(&host).is_some_and(|e| e.owner != *client_id) {
                                rejected.push(RejectedRoute { hostname: host, reason: "conflict".into() });
                            } else {
                                routes.insert(host.clone(), RouteEntry { owner: client_id.clone(), open: out_tx.clone() });
                                accepted.push(host);
                            }
                        }
                        drop(routes);
                        eprintln!("control: {client_id:?} registered {accepted:?}, rejected {rejected:?}");
                        if write_frame(c, &ControlMessage::Registered { accepted, rejected }).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {
                        let _ = write_frame(c, &ControlMessage::Error { reason: "unexpected_message".into() }).await;
                        break;
                    }
                    Err(_) => break, // control channel closed
                }
            }
        }
    }
    client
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
    let mut req = httparse::Request::new(&mut headers);
    let host = match req.parse(&buf) {
        Ok(_) => headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("host"))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(host_from_header),
        Err(_) => None,
    };
    let Some(host) = host else {
        let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
        return;
    };

    let entry = shared.routes.lock().await.get(&host).map(|e| e.open.clone());
    let Some(open) = entry else {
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
        return;
    };

    // Ask the owning client's driver task to open a stream, then forward raw HTTP.
    let (resp_tx, resp_rx) = oneshot::channel();
    let opened = open.send(resp_tx).await;
    let mut stream = match opened {
        Ok(()) => match resp_rx.await {
            Ok(Ok(s)) => s.compat(),
            _ => {
                eprintln!("https {peer}: cannot open stream to owner of {host:?}");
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
    if write_frame(&mut stream, &host).await.is_err() {
        return;
    }
    // Forward the bytes we already read (request line + headers + any body
    // bytes that arrived with them), then pipe both directions.
    if stream.write_all(&buf).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut tls, &mut stream).await;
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
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok(c) => {
                tls_config = Some(c);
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

    let shared = Arc::new(Shared {
        routes: Mutex::new(HashMap::new()),
        creds: config.clients.iter().map(|c| (c.client_id.clone(), ClientCredential {
            client_id: c.client_id.clone(),
            token: c.token.clone(),
            allowed_hostnames: c.allowed_hostnames.clone(),
        })).collect(),
        conns: Mutex::new(HashMap::new()),
    });

    println!("jumar-server");
    println!("  https    : {}", config.https_addr);
    println!("  control  : {}", config.control_addr);
    for c in &config.certificates {
        let source = match (&c.cert_file, &c.acme) {
            (Some(f), _) => f.clone(),
            (None, Some(_)) => "acme".to_string(),
            _ => "?".to_string(),
        };
        println!("  cert     : {} ({})", c.zone, source);
    }
    println!("  clients  : {}", config.clients.len());

    let control_listener = TcpListener::bind(&config.control_addr).await.unwrap_or_else(|e| {
        eprintln!("cannot bind control {}: {e}", config.control_addr);
        std::process::exit(1);
    });
    let https_listener = TcpListener::bind(&config.https_addr).await.unwrap_or_else(|e| {
        eprintln!("cannot bind https {}: {e}", config.https_addr);
        std::process::exit(1);
    });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    println!("listening.");
    loop {
        tokio::select! {
            Ok((stream, _)) = control_listener.accept() => {
                let shared = shared.clone();
                tokio::spawn(handle_control(stream, shared));
            }
            Ok((stream, _)) = https_listener.accept() => {
                let acceptor = acceptor.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls) => handle_https(tls, shared).await,
                        Err(e) => eprintln!("tls handshake failed: {e}"),
                    }
                });
            }
        }
    }
}
