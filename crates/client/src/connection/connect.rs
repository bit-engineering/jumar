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
    /// The server hostname did not resolve (or the system resolver
    /// configuration is unavailable).
    #[error("cannot resolve server address")]
    Resolve(#[source] jumar_common::BoxError),
    /// The derived yamux data-plane budget is unrepresentable —
    /// unreachable after config validation, kept honest anyway.
    #[error("data-plane stream budget invalid")]
    DataPlaneBudget(#[source] ConfigError),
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
    /// The handshake request write exceeded its deadline — a
    /// backpressured peer (zero window) must not park the dial task.
    #[error("handshake request write timed out after {0:?}")]
    HandshakeWriteTimeout(Duration),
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
    /// Whether the data plane was up when the attempt failed (the
    /// supervisor treats it as a momentary connection for the
    /// backoff cadence).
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
    ca_trust: &crate::config::CaTrust,
) -> Result<tokio_rustls::TlsConnector, DialError> {
    // CaTrust::Only drops the built-in public roots — trust is
    // restricted to the configured CA. The invalid combination (only
    // without a CA) is unrepresentable in the enum; validation
    // rejects it at load.
    let mut roots = if ca_trust.only_configured() {
        rustls::RootCertStore::empty()
    } else {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    if let Some(path) = ca_trust.path() {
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

/// Write the handshake request within one deadline — a peer that
/// negotiates TLS but then advertises a zero window must not park the
/// dial task in write_all before the reader/driver starts. Generic
/// over AsyncWrite so the backpressure behavior is unit-testable with
/// a duplex stream.
async fn write_handshake_request<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    request: &str,
    timeout: Duration,
) -> Result<(), DialError> {
    match tokio::time::timeout(timeout, w.write_all(request.as_bytes())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(DialError::HandshakeWrite(e)),
        Err(_) => Err(DialError::HandshakeWriteTimeout(timeout)),
    }
}

/// One connection attempt: TCP + keepalive + TLS + the slim control
/// handshake (auth + version only), then the yamux data plane with the
/// client-opened control stream.
pub async fn establish(config: &ClientConfig) -> Result<Established, DialError> {
    let (host, port) = parse_server_addr(&config.server_addr).map_err(DialError::Address)?;
    // Resolve + TCP connect share ONE absolute deadline (the dial
    // module resolves hostnames with a cancellable async resolver —
    // TcpStream::connect(&str) would leak blackholed lookups onto
    // the blocking pool).
    let dial_deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let stream = match crate::dial::dial_tcp(&host, port, dial_deadline).await {
        Ok(s) => s,
        Err(crate::dial::DialTcpError::Connect(e)) => return Err(DialError::Connect(e)),
        Err(crate::dial::DialTcpError::ConnectTimeout) => {
            return Err(DialError::ConnectTimeout(CONNECT_TIMEOUT))
        }
        Err(e) => return Err(DialError::Resolve(Box::new(e))),
    };
    // TCP keepalive: detect silently dead peers (NAT idle
    // timeouts, router reconnects). Best effort — the v4 ping/pong
    // liveness is the primary mechanism (PROTOCOL.md §4.4).
    jumar_common::timing::set_tcp_keepalive(&stream);
    let connector = tls_connector(&config.ca_trust).await?;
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
    // version offer only (PROTOCOL.md §3.1). The write is bounded like
    // every other dial phase — a peer that negotiates TLS but then
    // advertises a zero window must not park the dial task in write_all
    // before the reader/driver starts.
    let request = build_handshake_request(&host, &config.token);
    write_handshake_request(&mut tls, &request, HANDSHAKE_TIMEOUT).await?;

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
    // Yamux receive-side sizing aligned with the derived app caps
    // (data_plane_stream_budget): the stream cap is the inbound
    // data-stream cap plus an equal headroom margin plus the one
    // control stream, so the application semaphore rejection always
    // fires before the transport's connection-terminating cap; the
    // aggregate receive window gives every allowed stream its initial
    // credit. The window is lifted while reconfiguring because every
    // yamux setter cross-checks it against the CURRENT stream count.
    let (streams, window) = match jumar_common::timing::data_plane_stream_budget(
        config.max_inbound_streams(),
        config.max_inbound_streams(), // headroom: one more app cap
        yamux::DEFAULT_CREDIT as usize,
    ) {
        Ok(budget) => budget,
        Err(e) => return Err(DialError::DataPlaneBudget(e)),
    };
    let mut yamux_config = yamux::Config::default();
    yamux_config.set_max_connection_receive_window(None);
    yamux_config.set_max_num_streams(streams);
    yamux_config.set_max_connection_receive_window(Some(window));
    let mut conn = yamux::Connection::new(io.compat(), yamux_config, yamux::Mode::Client);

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
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn handshake_request_write_times_out_on_a_backpressured_peer() {
        // regression: the request write had no deadline — a peer that
        // negotiates TLS but advertises a zero window parked the dial
        // task in write_all. A duplex stream with capacity smaller
        // than the request blocks the write deterministically (the
        // read half stays alive; dropping it would fail with
        // BrokenPipe instead of blocking).
        let (mut w, _r) = tokio::io::duplex(8);
        let request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let err = write_handshake_request(&mut w, request, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(
            matches!(err, DialError::HandshakeWriteTimeout(_)),
            "expected HandshakeWriteTimeout, got {err}"
        );
    }

    #[tokio::test]
    async fn handshake_request_write_succeeds_within_the_deadline() {
        let (mut w, mut r) = tokio::io::duplex(1024);
        let request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        write_handshake_request(&mut w, request, Duration::from_secs(1))
            .await
            .unwrap();
        let mut buf = vec![0u8; request.len()];
        r.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, request.as_bytes());
    }

    #[tokio::test]
    async fn ca_trust_only_without_a_readable_ca_fails_closed() {
        // CaTrust::Only always carries a path — the invalid
        // combination is unrepresentable in the enum — but an
        // unreadable/missing CA file must still fail the dial loudly.
        let err = match tls_connector(&crate::config::CaTrust::Only(
            "/nonexistent/ca.pem".to_string(),
        ))
        .await
        {
            Err(e) => jumar_common::logging::error_chain(&e),
            Ok(_) => panic!("unreadable CA file must fail"),
        };
        assert!(err.contains("cannot read /nonexistent/ca.pem"), "{err}");
    }

    #[tokio::test]
    async fn default_path_builds_public_roots() {
        // CaTrust::System: the built-in public roots path.
        assert!(tls_connector(&crate::config::CaTrust::System).await.is_ok());
    }
}
