//! The HTTPS edge: terminate the visitor's TLS connection, route by Host
//! header, and either hand the connection to the control channel or forward
//! it raw over the owning client's yamux connection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use jumar_common::{host_from_header, write_frame, StreamHello};

use crate::http::header;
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

    // Read until the end of the HTTP request headers, then route by Host.
    // #13: the per-read timeout is bounded by one total deadline, so a
    // slowloris drip-feeding bytes cannot hold the connection open forever.
    let deadline = Instant::now() + shared.limits.header_timeout();
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    loop {
        let mut tmp = [0u8; 8192];
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            eprintln!("https {peer}: total header deadline exceeded");
            return;
        }
        let n = match tokio::time::timeout(remaining, tls.read(&mut tmp)).await {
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
    let host = {
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req.parse(&buf);
        match parsed {
            Ok(_) => header(&headers, "host").map(host_from_header),
            Err(_) => None,
        }
    };
    let Some(host) = host else {
        let _ = tls
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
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
        }
        Action::Forward(dest) => {
            // #13: bound concurrent streams per client connection; a visitor
            // opening idle connections must not exhaust a stack's streams.
            let Ok(_permit) = dest.streams.clone().try_acquire_owned() else {
                eprintln!("https {peer}: stream limit reached for {host:?}");
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            };
            let (resp_tx, resp_rx) = oneshot::channel();
            let opened = dest.open.send(resp_tx).await;
            let mut stream = match opened {
                Ok(()) => match resp_rx.await {
                    Ok(Ok(s)) => s.compat(),
                    _ => {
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
            // Stream-open frame: v2 carries the visitor address (server-
            // authoritative) for PROXY protocol / XFF at the client; v1
            // keeps the legacy hostname-only frame for 0.1.x clients.
            let frame_sent = if dest.v2 {
                write_frame(
                    &mut stream,
                    &StreamHello {
                        hostname: host.clone(),
                        peer,
                    },
                )
                .await
            } else {
                write_frame(&mut stream, &host).await
            };
            if frame_sent.is_err() {
                return;
            }
            // Forward the bytes we already read (request line + headers +
            // any body bytes), then pipe both directions.
            if stream.write_all(&buf).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut stream).await;
        }
    }
}
