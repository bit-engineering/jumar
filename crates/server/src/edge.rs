//! The HTTPS edge: terminate the visitor's TLS connection, route by Host
//! header, and either hand the connection to the control channel or forward
//! it raw over the owning client's yamux connection.

use jumar_common::logging::warn;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::{host_from_header, write_frame, ControlVersion, StreamHello, StreamOpenV3};

use crate::http::{header, respond_not_found, RESP_400, RESP_431, RESP_502, RESP_503};
use crate::state::{ClientDest, Dest, RouteEntry, Shared};

pub async fn handle_https(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
) {
    // #16: canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs and in the
    // StreamHello frame's visitor address.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();

    // The edge port the visitor connected to — carried in v3 stream-open
    // frames (#61) as route identifier and PROXY destination port.
    let edge_port = match tls.get_ref().0.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            warn!("https {peer}: cannot determine local address: {e}");
            return;
        }
    };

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
            crate::handle_control(tls, &headers, shared, peer_addr).await;
        }
        Action::NotFound => {
            warn!("https {peer}: no route for {host:?}");
            respond_not_found(&mut tls).await;
        }
        Action::Forward(dest) => {
            // #13: bound concurrent streams per client connection; a visitor
            // opening idle connections must not exhaust a stack's streams.
            let Ok(_permit) = dest.streams.clone().try_acquire_owned() else {
                warn!("https {peer}: stream limit reached for {host:?}");
                let _ = tls.write_all(RESP_503).await;
                return;
            };
            let (resp_tx, resp_rx) = oneshot::channel();
            let opened = dest.open.send(resp_tx).await;
            let mut stream = match opened {
                Ok(()) => match resp_rx.await {
                    Ok(Ok(s)) => s.compat(),
                    _ => {
                        let _ = tls.write_all(RESP_502).await;
                        return;
                    }
                },
                Err(_) => {
                    warn!("https {peer}: owner of {host:?} is gone");
                    let _ = tls.write_all(RESP_502).await;
                    return;
                }
            };
            // Stream-open frame, by negotiated version (#61): v3 carries
            // the edge-side facts (port, hostname, tls_terminated) plus the
            // server-authoritative visitor address; v2 the StreamHello; v1
            // the legacy hostname-only frame for 0.1.x clients.
            let frame_sent = match dest.version {
                ControlVersion::V3 => {
                    write_frame(
                        &mut stream,
                        &StreamOpenV3 {
                            port: edge_port,
                            hostname: Some(host.clone()),
                            peer,
                            tls_terminated: true, // handle_https terminates TLS
                        },
                    )
                    .await
                }
                ControlVersion::V2 => {
                    write_frame(
                        &mut stream,
                        &StreamHello {
                            hostname: host.clone(),
                            peer,
                        },
                    )
                    .await
                }
                ControlVersion::V1 => write_frame(&mut stream, &host).await,
            };
            if frame_sent.is_err() {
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
