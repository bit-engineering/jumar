//! Dial, TLS and the control handshake: everything up to the
//! established yamux data plane with the client-opened control stream,
//! before any control-stream traffic flows.

use jumar_common::logging::{info, sanitize_log_field, warn};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{parse_server_addr, ClientConfig};
use jumar_common::config::ConfigError;
use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::prefixed::PrefixedStream;
use jumar_common::CONTROL_PROTOCOL_V4;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::handshake::{build_handshake_request, parse_handshake_response, HandshakeOutcome};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Bound the TCP connect so a blackholed host cannot hang until the
/// kernel SYN timeout (~2 min) instead of following the backoff cadence.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The yamux data plane over TLS (with any leftover handshake bytes
/// prepended).
pub type EdgeConn = yamux::Connection<
    tokio_util::compat::Compat<PrefixedStream<tokio_rustls::client::TlsStream<TcpStream>>>,
>;
/// One yamux stream after the tokio/futures compat wrap.
pub type ControlIo = tokio_util::compat::Compat<yamux::Stream>;

/// An established connection: the data plane plus the client-opened
/// control stream (not yet split).
pub struct Established {
    pub host: String,
    pub port: u16,
    /// The edge IP as connected (PROXY line destination address; the
    /// destination PORT comes from each stream frame).
    pub edge_ip: Option<IpAddr>,
    pub conn: EdgeConn,
    pub control: ControlIo,
}

/// A failed attempt: whether a connection existed (drives the backoff
/// cadence) and the server-directed reconnect delay from a Retry-After
/// header on 429/503, if any.
pub struct ConnectFailed {
    pub was_connected: bool,
    pub retry_after: Option<Duration>,
}

impl ConnectFailed {
    /// The dial/TLS/handshake never completed.
    fn dial() -> Self {
        Self {
            was_connected: false,
            retry_after: None,
        }
    }
    /// The data plane was up but the control stream could not be opened.
    fn established() -> Self {
        Self {
            was_connected: true,
            retry_after: None,
        }
    }
}

pub async fn tls_connector(
    ca_cert: &Option<String>,
    ca_cert_only: bool,
) -> Result<tokio_rustls::TlsConnector, ConfigError> {
    // ca_cert_only drops the built-in public roots — trust is
    // restricted to the configured CA. Fail closed if it is set without
    // a CA (validation rejects this at startup; defense in depth here).
    if ca_cert_only && ca_cert.is_none() {
        return Err(ConfigError::Validation(
            "ca_cert_only requires ca_cert".to_string(),
        ));
    }
    let mut roots = if ca_cert_only {
        rustls::RootCertStore::empty()
    } else {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    if let Some(path) = ca_cert {
        // capped read (mirrors the server's) — a huge/sparse
        // file at the CA path must not be read whole on every dial.
        // bounded async read — a FIFO at the CA path (open blocks
        // until a writer appears) or a stalled filesystem must not park
        // the dial task.
        let pem =
            jumar_common::fsutil::read_file_capped_async(path, jumar_common::fsutil::MAX_PEM_BYTES)
                .await
                // FsError's Display is the exact message this
                // function always returned; the dial path only logs it.
                .map_err(|e| ConfigError::Read {
                    message: e.to_string(),
                    source: Some(Box::new(e)),
                })?;
        // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile.
        let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .map_err(|e| ConfigError::Parse {
                message: format!("cannot parse {path}: {e}"),
                source: Some(Box::new(e)),
            })?;
        for c in certs {
            roots.add(c).map_err(|e| ConfigError::Parse {
                message: format!("bad root cert in {path}: {e}"),
                source: Some(Box::new(e)),
            })?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConfigError::Validation(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// One connection attempt: TCP + keepalive + TLS + the slim control
/// handshake (auth + version only), then the yamux data plane with the
/// client-opened control stream.
pub async fn establish(config: &ClientConfig) -> Result<Established, ConnectFailed> {
    let (host, port) = match parse_server_addr(&config.server_addr) {
        Ok(hp) => hp,
        Err(e) => {
            // Unreachable after startup validation; fail the attempt honestly.
            warn!("cannot parse server address {:?}: {e}", config.server_addr);
            return Err(ConnectFailed::dial());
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
            return Err(ConnectFailed::dial());
        }
        Err(_) => {
            warn!("connect to {host}:{port} timed out after {CONNECT_TIMEOUT:?}");
            return Err(ConnectFailed::dial());
        }
    };
    // TCP keepalive: detect silently dead peers (NAT idle
    // timeouts, router reconnects). Best effort — the v4 ping/pong
    // liveness is the primary mechanism (PROTOCOL.md §4.4).
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(jumar_common::timing::TCP_KEEPALIVE_TIME)
        .with_interval(jumar_common::timing::TCP_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let connector = match tls_connector(&config.ca_cert, config.ca_cert_only).await {
        Ok(c) => c,
        Err(e) => {
            warn!("tls setup for {host}:{port} failed: {e}");
            return Err(ConnectFailed::dial()); // retry with backoff (ca_cert may appear later)
        }
    };
    let server_name = match ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(e) => {
            warn!("invalid server name {host:?}: {e}");
            return Err(ConnectFailed::dial());
        }
    };
    let mut tls =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await
        {
            Ok(Ok(t)) => t,
            // log the actual error — cert validation, reset and
            // timeout must be distinguishable in the logs.
            Ok(Err(e)) => {
                warn!("tls handshake with {host}:{port} failed: {e}");
                return Err(ConnectFailed::dial());
            }
            Err(_) => {
                warn!("tls handshake with {host}:{port} timed out after {HANDSHAKE_TIMEOUT:?}");
                return Err(ConnectFailed::dial());
            }
        };

    // Control handshake (v4): HTTP/1.1 Upgrade with Bearer auth and the
    // version offer only (PROTOCOL.md §3.1).
    let request = build_handshake_request(&host, &config.token);
    // a failed write is logged, not silent.
    if let Err(e) = tls.write_all(request.as_bytes()).await {
        warn!("cannot send handshake request to {host}:{port}: {e}");
        return Err(ConnectFailed::dial());
    }

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame.
    // total byte cap, mirroring the server's header cap — a
    // malicious/buggy server must not grow this buffer without bound.
    let (buf, header_end) = match read_headers(&mut tls, HANDSHAKE_TIMEOUT, 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::TooLarge) => {
            warn!("handshake response headers too large from {host}:{port}");
            return Err(ConnectFailed::dial());
        }
        Err(e) => {
            // keep the reason — Closed vs Deadline look identical
            // without it (HeaderReadError is Debug-only).
            warn!("no handshake response from {host}:{port}: {e:?}");
            return Err(ConnectFailed::dial());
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
            return Err(ConnectFailed {
                was_connected: false,
                retry_after,
            });
        }
        Err(msg) => {
            // msg can embed the server-controlled X-Jumar-Error
            // header — sanitize before logging. HandshakeError's
            // Display is the exact message the parse always produced.
            warn!(
                "handshake with {host}:{port} failed: {}",
                sanitize_log_field(&msg.to_string(), 256)
            );
            return Err(ConnectFailed::dial());
        }
    }

    // Data plane: yamux over the TLS stream (with any leftover handshake
    // bytes prepended). The client opens exactly one stream — the control
    // stream; the server opens one stream per incoming visitor (PROTOCOL.md
    // §3.2).
    let io = PrefixedStream {
        prefix: std::io::Cursor::new(leftover),
        inner: tls,
    };
    let edge_ip: Option<IpAddr> = io.inner.get_ref().0.peer_addr().ok().map(|a| a.ip());
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);

    // Open the control stream (the one client-opened stream, PROTOCOL.md §3.2).
    let control = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_new_outbound(cx)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!("cannot open control stream to {host}:{port}: {e}");
            return Err(ConnectFailed::established());
        }
        Err(_) => {
            warn!("opening control stream to {host}:{port} timed out");
            return Err(ConnectFailed::established());
        }
    };

    Ok(Established {
        host,
        port,
        edge_ip,
        conn,
        control: control.compat(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ca_cert_only_without_ca_fails_closed() {
        // defense in depth — validation rejects this at startup,
        // the connector refuses it too (trusting nothing would break
        // every dial silently).
        let err = match tls_connector(&None, true).await {
            Err(e) => e.to_string(),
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
