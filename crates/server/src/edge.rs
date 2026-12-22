//! The edge listeners (#62, #83): terminate the visitor's connection (TLS
//! for sni mode, raw TCP for passthrough), route it, and either hand it
//! to the control channel or forward it raw over the owning client's yamux
//! connection.
//!
//! Since #83 the edge never parses visitor HTTP: sni-mode listeners route
//! exclusively by the TLS SNI name under the (port, hostname) key (#66),
//! with strict refusal of unmatched SNI names at the handshake (#73).

use jumar_common::logging::warn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

use jumar_common::{
    is_valid_hostname, normalize_hostname, write_frame, ControlVersion, RouteKey, StreamHello,
    StreamOpenV3,
};

use crate::http::{RESP_502, RESP_503};
use crate::state::{ClientDest, Dest, Shared};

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

/// Write an edge error response and close gracefully (#83). The edge reads
/// no visitor bytes on data routes, so the request may still be unread in
/// the receive buffer — dropping the socket right after the write would
/// turn the close into a TCP RST and the visitor would never see the
/// response. Send close_notify, then drain the read side briefly (ends
/// early when the visitor closes after `Connection: close`) before
/// dropping.
async fn respond_and_close(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, resp: &[u8]) {
    let _ = tls.write_all(resp).await;
    let _ = tls.shutdown().await;
    let mut sink = [0u8; 1024];
    let drain = async {
        loop {
            match tls.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
}

/// sni-mode listener (#62, #83): TLS terminated at the edge, routed by the
/// SNI name under the (port, hostname) key (#66) — the ONLY routing input;
/// the edge never parses visitor HTTP, so there is no Host-header confusion
/// and no header-parsing attack surface on data routes (#67).
///
/// Hosts the control channel when the lookup returns the preseeded control
/// route — which exists only on its configured port, so dispatch needs no
/// mode knowledge (#83). A covered SNI name without a route is closed after
/// the handshake; an SNI name matching no certificate zone never completes
/// the handshake at all (strict resolver, #73).
pub async fn handle_sni(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    port: u16,
) {
    let peer = peer_string(peer_addr);

    let sni = tls.get_ref().1.server_name().map(str::to_owned);
    let Some(sni) = sni else {
        warn!("sni {peer}: no SNI name on port {port} — closing");
        return;
    };
    let host = normalize_hostname(&sni);
    if !is_valid_hostname(&host) {
        warn!("sni {peer}: invalid SNI name {sni:?} on port {port} — closing");
        return;
    }

    let key = RouteKey {
        port,
        hostname: Some(host.clone()),
    };
    match lookup(&shared, &key).await {
        None => warn!("sni {peer}: no route for {host:?} on port {port} — closing"),
        Some(Dest::Control) => {
            // Reachable only on the control route's configured port (#83:
            // dispatch by SNI, not by Host header).
            crate::handle_control(tls, shared, peer_addr).await;
        }
        Some(Dest::Client(dest)) => {
            let (_permit, mut stream) = match open_stream(&dest).await {
                Ok(s) => s,
                Err(OpenError::Limit) => {
                    warn!("sni {peer}: stream limit reached for {host:?}");
                    respond_and_close(&mut tls, RESP_503).await;
                    return;
                }
                Err(OpenError::Gone) => {
                    warn!("sni {peer}: owner of {host:?} is gone");
                    respond_and_close(&mut tls, RESP_502).await;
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
            // Pipe raw from the first byte — the edge read nothing (#83).
            // Idle timeout (#22, default 300 s since #72; 0 opts out).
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
