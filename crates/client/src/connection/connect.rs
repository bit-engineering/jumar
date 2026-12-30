//! Dial, TLS and the control handshake: everything up to the
//! established yamux data plane with the client-opened control stream,
//! before any control-stream traffic flows.

use jumar_common::logging::{info, sanitize_log_field};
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

/// Why a dial attempt failed: the stage plus the typed cause. Display
/// carries context only — the boundary log in `run_connection` adds
/// the address and renders the chain via `logging::error_chain`.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// The configured server address did not parse (unreachable after
    /// startup validation; kept honest anyway).
    #[error("cannot parse server address")]
    Address(#[source] ConfigError),
    /// The TCP connect failed.
    #[error("tcp connect failed")]
    Connect(#[source] std::io::Error),
    #[error("tcp connect timed out after {0:?}")]
    ConnectTimeout(Duration),
    /// The TLS connector setup failed (CA load/parse).
    #[error("tls setup failed")]
    TlsSetup(#[source] ConfigError),
    /// The rustls builder rejected the stack setup — not
    /// operator-fixable config, so not a ConfigError.
    #[error("rustls rejected the TLS stack setup")]
    TlsBuilder(#[source] rustls::Error),
    /// The host is not a valid TLS server name.
    #[error("invalid server name")]
    ServerName(#[source] jumar_common::BoxError),
    /// The TLS handshake failed.
    #[error("tls handshake failed")]
    TlsHandshake(#[source] std::io::Error),
    #[error("tls handshake timed out after {0:?}")]
    TlsHandshakeTimeout(Duration),
    /// The handshake request write failed.
    #[error("handshake request write failed")]
    HandshakeWrite(#[source] std::io::Error),
    /// The handshake response headers exceeded the cap.
    #[error("handshake response headers too large")]
    HeadersTooLarge,
    /// The handshake response could not be read.
    #[error("no handshake response")]
    HandshakeRead(#[source] HeaderReadError),
    /// The server throttled the handshake (429/503); carries the
    /// server-directed reconnect delay.
    #[error("server throttled the handshake (status {status:?}), retry-after: {retry_after:?}")]
    Throttled {
        status: Option<u16>,
        retry_after: Option<Duration>,
    },
    /// The server rejected the handshake; the message is pre-sanitized
    /// (it can embed the server-controlled X-Jumar-Error header).
    #[error("handshake rejected: {0}")]
    Rejected(String),
    /// The control stream could not be opened — the data plane was up.
    #[error("control stream open failed")]
    ControlStream(#[source] yamux::ConnectionError),
    #[error("control stream open timed out")]
    ControlStreamTimeout,
}

impl DialError {
    /// Whether the data plane was up when the attempt failed (drives
    /// the backoff reset in the supervisor).
    pub fn was_connected(&self) -> bool {
        matches!(
            self,
            DialError::ControlStream(_) | DialError::ControlStreamTimeout
        )
    }

    /// The server-directed reconnect delay, when the server sent one.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            DialError::Throttled { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

pub async fn tls_connector(
    ca_cert: &Option<String>,
    ca_cert_only: bool,
) -> Result<tokio_rustls::TlsConnector, DialError> {
    // ca_cert_only drops the built-in public roots — trust is
    // restricted to the configured CA. Fail closed if it is set without
    // a CA (validation rejects this at startup; defense in depth here).
    if ca_cert_only && ca_cert.is_none() {
        return Err(DialError::TlsSetup(ConfigError::Validation(
            "ca_cert_only requires ca_cert".to_string(),
        )));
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
                .map_err(|e| {
                    DialError::TlsSetup(
                        ConfigError::read(format!("cannot read {path}")).caused_by(e),
                    )
                })?;
        // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile.
        let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .map_err(|e| {
                DialError::TlsSetup(ConfigError::parse(format!("cannot parse {path}")).caused_by(e))
            })?;
        for c in certs {
            roots.add(c).map_err(|e| {
                DialError::TlsSetup(
                    ConfigError::parse(format!("bad root cert in {path}")).caused_by(e),
                )
            })?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(DialError::TlsBuilder)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// One connection attempt: TCP + keepalive + TLS + the slim control
/// handshake (auth + version only), then the yamux data plane with the
/// client-opened control stream.
pub async fn establish(config: &ClientConfig) -> Result<Established, DialError> {
    let (host, port) = parse_server_addr(&config.server_addr).map_err(DialError::Address)?;
    let stream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(DialError::Connect(e)),
        Err(_) => return Err(DialError::ConnectTimeout(CONNECT_TIMEOUT)),
    };
    // TCP keepalive: detect silently dead peers (NAT idle
    // timeouts, router reconnects). Best effort — the v4 ping/pong
    // liveness is the primary mechanism (PROTOCOL.md §4.4).
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(jumar_common::timing::TCP_KEEPALIVE_TIME)
        .with_interval(jumar_common::timing::TCP_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let connector = tls_connector(&config.ca_cert, config.ca_cert_only).await?;
    let server_name =
        ServerName::try_from(host.clone()).map_err(|e| DialError::ServerName(Box::new(e)))?;
    let mut tls =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await
        {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return Err(DialError::TlsHandshake(e)),
            Err(_) => return Err(DialError::TlsHandshakeTimeout(HANDSHAKE_TIMEOUT)),
        };

    // Control handshake (v4): HTTP/1.1 Upgrade with Bearer auth and the
    // version offer only (PROTOCOL.md §3.1).
    let request = build_handshake_request(&host, &config.token);
    tls.write_all(request.as_bytes())
        .await
        .map_err(DialError::HandshakeWrite)?;

    // Read the response headers; keep any bytes past the header terminator
    // — they may already be the server's first yamux frame.
    // total byte cap, mirroring the server's header cap — a
    // malicious/buggy server must not grow this buffer without bound.
    let (buf, header_end) = match read_headers(&mut tls, HANDSHAKE_TIMEOUT, 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::TooLarge) => return Err(DialError::HeadersTooLarge),
        Err(e) => return Err(DialError::HandshakeRead(e)),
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
            return Err(DialError::Throttled {
                status,
                retry_after,
            });
        }
        Err(msg) => {
            // msg can embed the server-controlled X-Jumar-Error
            // header — sanitize before it reaches any log.
            return Err(DialError::Rejected(sanitize_log_field(
                &msg.to_string(),
                256,
            )));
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
        Ok(Err(e)) => return Err(DialError::ControlStream(e)),
        Err(_) => return Err(DialError::ControlStreamTimeout),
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
            Err(e) => jumar_common::logging::error_chain(&e),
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
