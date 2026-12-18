//! jumar client — agent component.
//!
//! Connects to the edge's HTTPS port with TLS, performs the control
//! handshake (HTTP Upgrade + Bearer token + X-Jumar-Route headers, see
//! docs/PROTOCOL.md), then serves tunneled request streams by piping them
//! to the local backends. Reconnects with backoff when the connection drops.

use std::sync::Arc;
use std::time::Duration;

use jumar_common::{normalize_hostname, parse_server_addr, read_frame, ClientConfig, RouteConfig};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// A stream that first yields `prefix` bytes, then delegates to the inner
/// stream — used to hand bytes read past the 101 response headers to yamux
/// instead of discarding them (issue #10).
struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let total = self.prefix.get_ref().len();
        if pos < total {
            let take = (total - pos).min(buf.remaining());
            let start = pos;
            buf.put_slice(&self.prefix.get_ref()[start..start + take]);
            self.prefix.set_position((pos + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One inbound request stream: read the hostname frame, then pipe raw HTTP
/// between the stream and the local backend.
async fn handle_request(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    routes: Arc<Vec<RouteConfig>>,
) {
    let hostname: String = match read_frame(&mut stream).await {
        Ok(h) => h,
        Err(_) => return,
    };
    let backend = routes
        .iter()
        .find(|r| normalize_hostname(&r.hostname) == normalize_hostname(&hostname))
        .map(|r| r.backend.clone());
    let Some(backend) = backend else {
        eprintln!("request for {hostname:?}: no local route, dropping stream");
        return;
    };
    match TcpStream::connect(&backend).await {
        Ok(mut backend_stream) => {
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend_stream).await;
        }
        Err(e) => eprintln!("request for {hostname:?}: cannot reach backend {backend}: {e}"),
    }
}

fn tls_connector(ca_cert: &Option<String>) -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_cert {
        let pem = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot parse {path}: {e}"))?;
        for c in certs {
            roots.add(c).map_err(|e| format!("bad root cert in {path}: {e}"))?;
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

/// Run one control connection until it drops; returns when the client
/// should reconnect.
async fn run_connection(config: &ClientConfig, routes: Arc<Vec<RouteConfig>>) -> bool {
    let (host, port) = parse_server_addr(&config.server_addr);
    let stream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot connect to {host}:{port}: {e}");
            return false;
        }
    };
    // TCP keepalive (issue #8): detect silently dead peers (NAT idle
    // timeouts, router reconnects) instead of waiting on poll_next_inbound
    // forever. Best effort — ignore platforms that refuse the settings.
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let connector = match tls_connector(&config.ca_cert) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("tls setup failed: {e}");
            return false; // retry with backoff (ca_cert may appear later)
        }
    };
    let server_name = match ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("invalid server name {host:?}: {e}");
            return false;
        }
    };
    let mut tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await {
        Ok(Ok(t)) => t,
        _ => {
            eprintln!("tls handshake with {host}:{port} failed");
            return false;
        }
    };

    // Control handshake: HTTP/1.1 Upgrade with Bearer auth and route headers.
    let mut request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nX-Jumar-Client: {}\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n",
        config.token, config.client_id
    );
    for r in routes.iter() {
        request.push_str(&format!("X-Jumar-Route: {}\r\n", normalize_hostname(&r.hostname)));
    }
    request.push_str("\r\n");
    if tls.write_all(request.as_bytes()).await.is_err() {
        return false;
    }

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame (issue #10).
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let header_end = loop {
        let mut tmp = [0u8; 4096];
        let n = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                eprintln!("no handshake response from {host}:{port}");
                return false;
            }
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
    };
    let leftover = buf[header_end..].to_vec();
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let status = match resp.parse(&buf) {
        Ok(httparse::Status::Complete(_)) => resp.code,
        _ => {
            eprintln!("malformed handshake response");
            return false;
        }
    };
    let header = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::to_string)
    };
    match status {
        Some(101) => {
            eprintln!("upgraded to jumar-control-v1");
            if let Some(a) = header("x-jumar-accepted") {
                eprintln!("registered: {a}");
            }
            if let Some(r) = header("x-jumar-rejected") {
                eprintln!("rejected: {r}");
            }
        }
        Some(401) => {
            eprintln!("server rejected the token (401)");
            return false;
        }
        Some(400) | Some(403) => {
            eprintln!("server refused the control connection ({status:?}), rejected: {}", header("x-jumar-rejected").unwrap_or_default());
            return false;
        }
        other => {
            eprintln!("unexpected handshake status {other:?}");
            return false;
        }
    }

    // Data plane: yamux over the TLS stream (with any leftover handshake
    // bytes prepended); the server opens one stream per incoming request.
    // The inbound poll drives the connection (yamux 0.14 has no background
    // driver task).
    let io = PrefixedStream {
        prefix: std::io::Cursor::new(leftover),
        inner: tls,
    };
    let mut conn = yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);
    loop {
        match futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            Some(Ok(stream)) => {
                tokio::spawn(handle_request(stream.compat(), routes.clone()));
            }
            _ => break, // connection closed or failed
        }
    }
    eprintln!("connection to {host}:{port} lost");
    true
}

#[tokio::main]
async fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "client.toml".to_string());

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("cannot read config {path}: {e}");
        std::process::exit(1);
    });
    let config: ClientConfig = toml::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    });
    for r in &config.routes {
        if !jumar_common::is_valid_hostname(&r.hostname) {
            eprintln!("invalid route hostname {:?}", r.hostname);
            std::process::exit(1);
        }
    }

    println!("jumar-client");
    println!("  server   : {} ({})", config.server_addr, config.client_id);
    for route in &config.routes {
        println!("  route    : {} -> {}", route.hostname, route.backend);
    }

    let routes = Arc::new(config.routes.clone());
    let mut backoff = MIN_BACKOFF;
    loop {
        let was_connected = run_connection(&config, routes.clone()).await;
        if was_connected {
            backoff = MIN_BACKOFF; // reset after a successful connection
        }
        eprintln!("reconnecting in {backoff:?}");
        tokio::time::sleep(backoff).await;
        backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
    }
}
