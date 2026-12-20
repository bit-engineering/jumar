//! The edge listeners (#62): terminate the visitor's connection (TLS for
//! https/sni modes, raw TCP for passthrough), route it, and either hand it
//! to the control channel or forward it raw over the owning client's yamux
//! connection.

use jumar_common::logging::warn;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::{
    host_from_header, is_valid_hostname, normalize_hostname, write_frame, ControlVersion,
    RouteKey, StreamHello, StreamOpenV3,
};

use crate::http::{header, respond_not_found, RESP_400, RESP_431, RESP_502, RESP_503};
use crate::state::{ClientDest, Dest, RouteEntry, Shared};

/// Why a client stream could not be opened (#13).
#[derive(Debug)]
enum OpenError {
    /// Per-client concurrent stream limit reached.
    Limit,
    /// The owning connection is gone.
    Gone,
}

/// Open a request stream on a client connection. The returned permit must
/// be held for as long as the stream is in use (#13: bounds concurrent
/// streams per client connection).
async fn open_stream(
    dest: &ClientDest,
) -> Result<(OwnedSemaphorePermit, Compat<yamux::Stream>), OpenError> {
    let permit = dest
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| OpenError::Limit)?;
    let (resp_tx, resp_rx) = oneshot::channel();
    dest.open.send(resp_tx).await.map_err(|_| OpenError::Gone)?;
    match resp_rx.await {
        Ok(Ok(s)) => Ok((permit, s.compat())),
        _ => Err(OpenError::Gone),
    }
}

/// Stream-open frame, by negotiated version (#61/#62). `hostname` is None
/// for port-based (passthrough) routes, which exist on v3 connections
/// only — pre-v3 frames cannot represent them and fail here.
async fn send_open_frame(
    stream: &mut Compat<yamux::Stream>,
    version: ControlVersion,
    port: u16,
    hostname: Option<&str>,
    peer: &str,
    tls_terminated: bool,
) -> std::io::Result<()> {
    let no_hostname = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "port-based route on a pre-v3 connection",
        )
    };
    match version {
        ControlVersion::V3 => {
            write_frame(
                stream,
                &StreamOpenV3 {
                    port,
                    hostname: hostname.map(str::to_owned),
                    peer: peer.to_owned(),
                    tls_terminated,
                },
            )
            .await
        }
        ControlVersion::V2 => {
            let host = hostname.ok_or_else(no_hostname)?;
            write_frame(
                stream,
                &StreamHello {
                    hostname: host.to_owned(),
                    peer: peer.to_owned(),
                },
            )
            .await
        }
        ControlVersion::V1 => {
            let host = hostname.ok_or_else(no_hostname)?;
            write_frame(stream, &host.to_owned()).await
        }
    }
}

/// Look up a route destination under the routes lock (#66: exact key
/// match — no fallback, no any-port wildcard).
async fn lookup(shared: &Shared, key: &RouteKey) -> Option<Dest> {
    shared.routes.lock().await.get(key).map(|e| e.dest.clone())
}

/// Canonical visitor address string (#16: ::ffff:a.b.c.d → a.b.c.d).
fn peer_string(peer_addr: SocketAddr) -> String {
    SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string()
}

/// https-mode listener: TLS terminated at the edge, routed by HTTP Host
/// header under the (port, hostname) key (#66). Hosts the control channel
/// (via the preseeded control route on its configured port).
pub async fn handle_https(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
) {
    let peer = peer_string(peer_addr);

    // Read until the end of the HTTP request headers, then route by Host.
    // #13: one total deadline, so a slowloris drip-feeding bytes cannot
    // hold the connection open forever.
    let (buf, _) = match read_headers(&mut tls, shared.limits.header_timeout(), 64 * 1024).await {
        Ok(r) => r,
        Err(HeaderReadError::Deadline) => {
            warn!("https {peer}: total header deadline exceeded");
            return;
        }
        Err(HeaderReadError::TooLarge) => {
            let _ = tls.write_all(RESP_431).await;
            return;
        }
        Err(HeaderReadError::Closed) => return,
    };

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
        let _ = tls.write_all(RESP_400).await;
        return;
    };

    enum Action {
        Control,
        Forward(ClientDest),
        NotFound,
    }
    let action = {
        let key = RouteKey {
            port,
            hostname: Some(host.clone()),
        };
        let routes = shared.routes.lock().await;
        match routes.get(&key) {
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
            crate::handle_control(tls, &headers, shared, peer_addr).await;
        }
        Action::NotFound => {
            warn!("https {peer}: no route for {host:?}");
            respond_not_found(&mut tls).await;
        }
        Action::Forward(dest) => {
            let (_permit, mut stream) = match open_stream(&dest).await {
                Ok(s) => s,
                Err(OpenError::Limit) => {
                    warn!("https {peer}: stream limit reached for {host:?}");
                    let _ = tls.write_all(RESP_503).await;
                    return;
                }
                Err(OpenError::Gone) => {
                    warn!("https {peer}: owner of {host:?} is gone");
                    let _ = tls.write_all(RESP_502).await;
                    return;
                }
            };
            // tls_terminated: handle_https terminates the visitor's TLS.
            if send_open_frame(&mut stream, dest.version, port, Some(&host), &peer, true)
                .await
                .is_err()
            {
                return;
            }
            // Forward the bytes we already read (request line + headers +
            // any body bytes), then pipe both directions — with the
            // optional idle timeout (#22, off by default).
            if stream.write_all(&buf).await.is_err() {
                return;
            }
            let _ = crate::pipe::pipe_with_idle_timeout(
                &mut tls,
                &mut stream,
                shared.limits.stream_idle_timeout(),
            )
            .await;
        }
    }
}

/// sni-mode listener (#62): TLS terminated at the edge, routed by the SNI
/// name under the (port, hostname) key (#66) — the same key shape as
/// https mode. No HTTP parsing — after the handshake the decrypted bytes
/// pipe raw to the client. Works with any client version (v1/v2 frames
/// carry the hostname).
pub async fn handle_sni(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
) {
    let peer = peer_string(peer_addr);

    let sni = tls.get_ref().1.server_name().map(str::to_owned);
    let Some(sni) = sni else {
        warn!("sni {peer}: no SNI name — closing");
        return;
    };
    let host = normalize_hostname(&sni);
    if !is_valid_hostname(&host) {
        warn!("sni {peer}: invalid SNI name {sni:?} — closing");
        return;
    }

    let key = RouteKey {
        port,
        hostname: Some(host.clone()),
    };
    match lookup(&shared, &key).await {
        None => warn!("sni {peer}: no route for {host:?} on port {port} — closing"),
        Some(Dest::Control) => {
            // Structurally unreachable: the control route is seeded only
            // on its https-mode port (#66). Defensive close, not a panic.
            warn!("sni {peer}: unexpected control route on port {port} — closing");
        }
        Some(Dest::Client(dest)) => {
            let (_permit, mut stream) = match open_stream(&dest).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("sni {peer}: cannot open stream for {host:?}: {e:?}");
                    return;
                }
            };
            // tls_terminated: the edge terminated the visitor's TLS.
            if send_open_frame(&mut stream, dest.version, port, Some(&host), &peer, true)
                .await
                .is_err()
            {
                return;
            }
            let _ = crate::pipe::pipe_with_idle_timeout(
                &mut tls,
                &mut stream,
                shared.limits.stream_idle_timeout(),
            )
            .await;
        }
    }
}

/// passthrough-mode listener (#62): raw TCP, no TLS at the edge. Routed by
/// the (port, no hostname) key (#66); the visitor's bytes (typically a TLS
/// session terminated at the backend) pipe end-to-end. Protocol v3 only —
/// port-only routes cannot exist on pre-v3 connections (#61).
pub async fn handle_passthrough(
    mut visitor: TcpStream,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
) {
    let peer = peer_string(peer_addr);
    let key = RouteKey {
        port,
        hostname: None,
    };

    let Some(Dest::Client(dest)) = lookup(&shared, &key).await else {
        warn!("passthrough {peer}: no client route on port {port} — closing");
        return;
    };
    let (_permit, mut stream) = match open_stream(&dest).await {
        Ok(s) => s,
        Err(e) => {
            warn!("passthrough {peer}: cannot open stream on port {port}: {e:?}");
            return;
        }
    };
    // tls_terminated: false — the visitor's TLS (if any) is end-to-end.
    if send_open_frame(&mut stream, dest.version, port, None, &peer, false)
        .await
        .is_err()
    {
        warn!("passthrough {peer}: cannot send open frame on port {port}");
        return;
    }
    let _ = crate::pipe::pipe_with_idle_timeout(
        &mut visitor,
        &mut stream,
        shared.limits.stream_idle_timeout(),
    )
    .await;
}
