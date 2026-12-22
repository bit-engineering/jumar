//! One control connection: TCP + TLS setup, the control handshake, then
//! the yamux data plane until the connection drops.

use jumar_common::logging::{info, warn};
use std::sync::Arc;
use std::time::Duration;

use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::{parse_server_addr, ClientConfig, RouteConfig, CONTROL_PROTOCOL_V3};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use std::net::IpAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::backend::handle_request;
use crate::handshake::{build_handshake_request, parse_handshake_response, HandshakeOutcome};
use crate::stream::PrefixedStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// #77: bound the TCP connect so a blackholed host cannot hang until the
/// kernel SYN timeout (~2 min) instead of following the backoff cadence.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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

/// One connection attempt. Returns (was_connected, server_retry_after):
/// the second element is the server-directed reconnect delay from a
/// Retry-After header on 429/503 (#21), if any.
pub async fn run_connection(
    config: ClientConfig,
    routes: Arc<Vec<RouteConfig>>,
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
    // timeouts, router reconnects) instead of waiting on poll_next_inbound
    // forever. Best effort — ignore platforms that refuse the settings.
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let connector = match tls_connector(&config.ca_cert) {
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

    // Control handshake: HTTP/1.1 Upgrade with Bearer auth and route headers.
    // Protocol v3 (#61/#63): stream frames carry edge-side facts
    // (StreamOpenV3) — port, optional hostname, visitor address, and
    // whether the edge terminated TLS.
    let request = build_handshake_request(&host, &config.token, &config.client_id, &routes);
    // #95: a failed write was previously silent — log it.
    if let Err(e) = tls.write_all(request.as_bytes()).await {
        warn!("cannot send handshake request to {host}:{port}: {e}");
        return (false, None);
    }

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame (issue #10).
    // #33: total byte cap, mirroring the server's header cap — a
    // malicious/buggy server must not grow this buffer without bound.
    // One total deadline for the whole response (like the server edge since
    // #13); previously each read got a fresh HANDSHAKE_TIMEOUT.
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
        Ok(HandshakeOutcome::Upgraded { accepted, rejected }) => {
            info!("upgraded to {CONTROL_PROTOCOL_V3}");
            if let Some(a) = accepted {
                info!("registered: {a}");
            }
            if let Some(r) = rejected {
                info!("rejected: {r}");
            }
        }
        Ok(HandshakeOutcome::Throttled {
            status,
            retry_after,
        }) => {
            warn!("server throttled the handshake ({status:?}), retry-after: {retry_after:?}");
            return (false, retry_after);
        }
        Err(msg) => {
            warn!("handshake with {host}:{port} failed: {msg}");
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
    // The edge IP as connected (for the PROXY line destination; the
    // destination PORT comes from each stream frame, #61).
    let edge_ip: Option<IpAddr> = io.inner.get_ref().0.peer_addr().ok().map(|a| a.ip());
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);
    // #96: an explicit loop instead of `while let Some(Ok(..))` — the
    // terminal error (reset, TLS failure, yamux protocol error) is the
    // reason the tunnel dropped and must reach the log; a clean close
    // (None) is logged distinctly. Reconnect behavior is unchanged.
    loop {
        match futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            Some(Ok(stream)) => {
                tokio::spawn(handle_request(
                    stream.compat(),
                    routes.clone(),
                    edge_ip,
                    config.backend_connect_timeout(),
                ));
            }
            Some(Err(e)) => {
                warn!("connection to {host}:{port} lost: {e}");
                return (true, None);
            }
            None => {
                warn!("connection to {host}:{port} closed cleanly by peer");
                return (true, None);
            }
        }
    }
}
