//! jumar client — agent component.
//!
//! Connects to the edge's HTTPS port with TLS, performs the control
//! handshake (HTTP Upgrade + Bearer token + X-Jumar-Route headers, see
//! docs/PROTOCOL.md), then serves tunneled request streams by piping them
//! to the local backends. Reconnects with backoff when the connection drops.

use std::sync::Arc;
use std::time::Duration;

use jumar_common::{
    normalize_hostname, parse_server_addr, read_frame, ClientConfig, RouteConfig, StreamHello,
    CONTROL_PROTOCOL_V2,
};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Upper bound for a server-directed Retry-After delay (#21), so a
/// malicious server cannot park the client indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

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

/// One inbound request stream: read the StreamHello frame, then pipe raw
/// HTTP between the stream and the local backend. If the route opted in,
/// prepend a PROXY protocol v1 line carrying the visitor address.
async fn handle_request(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    routes: Arc<Vec<RouteConfig>>,
    server_peer: String,
) {
    let hello: StreamHello = match read_frame(&mut stream).await {
        Ok(h) => h,
        Err(_) => return,
    };
    let route = routes
        .iter()
        .find(|r| normalize_hostname(&r.hostname) == normalize_hostname(&hello.hostname))
        .cloned();
    let Some(route) = route else {
        eprintln!(
            "request for {:?}: no local route, dropping stream",
            hello.hostname
        );
        return;
    };
    match TcpStream::connect(&route.backend).await {
        Ok(mut backend_stream) => {
            if route.proxy_protocol {
                if let Err(e) =
                    write_proxy_line(&mut backend_stream, &hello.peer, &server_peer).await
                {
                    eprintln!(
                        "request for {:?}: cannot write PROXY line: {e}",
                        hello.hostname
                    );
                    return;
                }
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend_stream).await;
        }
        Err(e) => eprintln!(
            "request for {:?}: cannot reach backend {}: {e}",
            hello.hostname, route.backend
        ),
    }
}

/// Write a PROXY protocol v1 line to the backend before piping.
async fn write_proxy_line(
    backend: &mut TcpStream,
    visitor: &str,
    server_peer: &str,
) -> std::io::Result<()> {
    let line = proxy_line(visitor, server_peer)?;
    backend.write_all(line.as_bytes()).await
}

/// Build a PROXY protocol v1 line:
/// `PROXY TCP4|TCP6 <src-ip> <dst-ip> <src-port> <dst-port>\r\n`.
/// Source = visitor (from the stream frame, server-authoritative), dest =
/// the edge address as connected by this client. The PROXY spec requires
/// both addresses in one line to share a family; on mismatch a same-family
/// placeholder destination is used (#16) — receivers care about the source.
fn proxy_line(visitor: &str, server_peer: &str) -> std::io::Result<String> {
    let (src_ip, src_port) = split_host_port(visitor);
    let (dst_ip, dst_port) = split_host_port(server_peer);
    if src_ip.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty visitor address",
        ));
    }
    // Canonicalize (::ffff:a.b.c.d → a.b.c.d) so family detection and the
    // emitted line never use mapped forms (#16).
    let src_ip = canonical_ip(&src_ip);
    let src_v6 = src_ip.contains(':');
    // #32: parse the destination; an empty or unparseable one (e.g.
    // peer_addr() failed) is treated like a family mismatch and gets the
    // same-family placeholder instead of producing a malformed line.
    let dst = dst_ip
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|a| a.to_canonical());
    let (family, dst_ip) = match (src_v6, dst) {
        (false, Some(std::net::IpAddr::V4(d))) => ("TCP4", d.to_string()),
        (true, Some(std::net::IpAddr::V6(d))) => ("TCP6", d.to_string()),
        (false, _) => ("TCP4", "0.0.0.0".to_string()),
        (true, _) => ("TCP6", "::".to_string()),
    };
    Ok(format!(
        "PROXY {family} {src_ip} {dst_ip} {src_port} {dst_port}\r\n"
    ))
}

/// Parse and canonicalize an IP string; unparseable input passes through.
fn canonical_ip(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) => addr.to_canonical().to_string(),
        Err(_) => ip.to_string(),
    }
}

/// Split "ip:port" (IPv6 bracketed) into (ip, port); missing port → 0.
fn split_host_port(addr: &str) -> (String, String) {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip, port)) = rest.split_once("]:") {
            return (ip.to_string(), port.to_string());
        }
    }
    match addr.rsplit_once(':') {
        Some((ip, port)) => (ip.to_string(), port.to_string()),
        None => (addr.to_string(), "0".to_string()),
    }
}

fn tls_connector(ca_cert: &Option<String>) -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_cert {
        let pem = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile (#42).
        let certs: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes())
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

/// Run one control connection until it drops; returns when the client
/// should reconnect.
/// One connection attempt. Returns (was_connected, server_retry_after):
/// the second element is the server-directed reconnect delay from a
/// Retry-After header on 429/503 (#21), if any.
async fn run_connection(
    config: &ClientConfig,
    routes: Arc<Vec<RouteConfig>>,
) -> (bool, Option<Duration>) {
    let (host, port) = parse_server_addr(&config.server_addr);
    let stream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot connect to {host}:{port}: {e}");
            return (false, None);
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
            return (false, None); // retry with backoff (ca_cert may appear later)
        }
    };
    let server_name = match ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("invalid server name {host:?}: {e}");
            return (false, None);
        }
    };
    let mut tls =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await
        {
            Ok(Ok(t)) => t,
            _ => {
                eprintln!("tls handshake with {host}:{port} failed");
                return (false, None);
            }
        };

    // Control handshake: HTTP/1.1 Upgrade with Bearer auth and route headers.
    // Protocol v2: stream frames carry the visitor address (StreamHello).
    let mut request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nX-Jumar-Client: {}\r\nConnection: Upgrade\r\nUpgrade: {CONTROL_PROTOCOL_V2}\r\n",
        config.token, config.client_id
    );
    for r in routes.iter() {
        request.push_str(&format!(
            "X-Jumar-Route: {}\r\n",
            normalize_hostname(&r.hostname)
        ));
    }
    request.push_str("\r\n");
    if tls.write_all(request.as_bytes()).await.is_err() {
        return (false, None);
    }

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame (issue #10).
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let header_end = loop {
        let mut tmp = [0u8; 4096];
        let n = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                eprintln!("no handshake response from {host}:{port}");
                return (false, None);
            }
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        // #33: total byte cap on the handshake response, mirroring the
        // server's header cap — a malicious/buggy server must not grow
        // this buffer without bound.
        if buf.len() > 64 * 1024 {
            eprintln!("handshake response headers too large from {host}:{port}");
            return (false, None);
        }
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
            return (false, None);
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
            // Verify the server echoed our protocol version — a v1 server
            // would send hostname-only frames we cannot parse.
            match header("upgrade").as_deref() {
                Some(CONTROL_PROTOCOL_V2) => eprintln!("upgraded to {CONTROL_PROTOCOL_V2}"),
                other => {
                    eprintln!("server did not negotiate {CONTROL_PROTOCOL_V2} (got {other:?}) — upgrade the server first");
                    return (false, None);
                }
            }
            if let Some(a) = header("x-jumar-accepted") {
                eprintln!("registered: {a}");
            }
            if let Some(r) = header("x-jumar-rejected") {
                eprintln!("rejected: {r}");
            }
        }
        Some(401) => {
            eprintln!("server rejected the token (401)");
            return (false, None);
        }
        Some(400) | Some(403) => {
            eprintln!(
                "server refused the control connection ({status:?}), rejected: {}",
                header("x-jumar-rejected").unwrap_or_default()
            );
            return (false, None);
        }
        Some(429) | Some(503) => {
            // #21: honor the server's Retry-After (seconds) as the
            // reconnect delay instead of the exponential backoff.
            let retry_after = header("retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            eprintln!("server throttled the handshake ({status:?}), retry-after: {retry_after:?}");
            return (false, retry_after);
        }
        other => {
            eprintln!("unexpected handshake status {other:?}");
            return (false, None);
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
    // The edge address as connected (for the PROXY line destination).
    let server_peer = io
        .inner
        .get_ref()
        .0
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);
    while let Some(Ok(stream)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        tokio::spawn(handle_request(
            stream.compat(),
            routes.clone(),
            server_peer.clone(),
        ));
    }
    eprintln!("connection to {host}:{port} lost");
    (true, None)
}

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — also used by ureq for the
    // self-update download (#38). Must be installed before any TLS use.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--version") {
        println!("jumar-client {}", jumar_common::VERSION);
        return;
    }
    if arg.as_deref() == Some("--self-update") {
        match jumar_common::self_update::self_update("jumar-client") {
            Ok(jumar_common::self_update::UpdateOutcome::AlreadyLatest) => println!(
                "jumar-client {} is already the latest release",
                jumar_common::VERSION
            ),
            Ok(jumar_common::self_update::UpdateOutcome::Updated { from, to }) => {
                println!("updated jumar-client {from} -> {to}; restart to run the new version")
            }
            Err(e) => {
                eprintln!("self-update failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let path = arg.unwrap_or_else(|| "client.toml".to_string());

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

    // #34: graceful shutdown on SIGTERM/SIGINT. The client usually runs as
    // PID 1 in its container, and the kernel only delivers signals to PID 1
    // when a handler is installed — without this, docker stop waits out the
    // full SIGKILL grace period. Direct exit is fine: the client is
    // stateless and simply redials on the next start.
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

    println!("jumar-client");
    println!("  server   : {} ({})", config.server_addr, config.client_id);
    for route in &config.routes {
        println!("  route    : {} -> {}", route.hostname, route.backend);
    }

    let routes = Arc::new(config.routes.clone());
    let mut backoff = MIN_BACKOFF;
    loop {
        let (was_connected, retry_after) = run_connection(&config, routes.clone()).await;
        if was_connected {
            backoff = MIN_BACKOFF; // reset after a successful connection
        }
        // #21: a server-directed Retry-After wins over the exponential
        // backoff (clamped to a sane range); otherwise back off exponentially.
        let delay = match retry_after {
            Some(d) => d.clamp(MIN_BACKOFF, MAX_RETRY_AFTER),
            None => backoff,
        };
        eprintln!("reconnecting in {delay:?}");
        tokio::time::sleep(delay).await;
        backoff = if retry_after.is_some() {
            MIN_BACKOFF
        } else {
            std::cmp::min(backoff * 2, MAX_BACKOFF)
        };
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_line_ipv4_both() {
        assert_eq!(
            proxy_line("203.0.113.7:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_ipv6_both() {
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP6 2001:db8::7 2001:db8::10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_family_mismatch_uses_placeholder() {
        // IPv4 visitor, IPv6 edge uplink -> TCP4 with placeholder dst (#16).
        assert_eq!(
            proxy_line("203.0.113.7:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 443\r\n"
        );
        // IPv6 visitor, IPv4 edge uplink -> TCP6 with placeholder dst.
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_canonicalizes_mapped_addresses() {
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d (#16).
        assert_eq!(
            proxy_line("[::ffff:203.0.113.7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_rejects_empty_visitor() {
        assert!(proxy_line("", "192.0.2.10:443").is_err());
    }

    #[test]
    fn proxy_line_empty_or_garbage_destination_uses_placeholder() {
        // #32: peer_addr() failed -> empty server_peer; must not emit a
        // malformed line with an empty destination address.
        assert_eq!(
            proxy_line("203.0.113.7:51234", "").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line("203.0.113.7:51234", "garbage").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 0\r\n"
        );
    }
}
