//! jumar client — agent component.
//!
//! Dials out to the server, authenticates with its pre-shared token,
//! registers the hostnames from its config, and forwards tunneled
//! requests to the local backends. Reconnects with backoff when the
//! connection drops. See docs/ARCHITECTURE.md and docs/PROTOCOL.md.

use std::sync::Arc;
use std::time::Duration;

use jumar_common::{
    is_valid_hostname, normalize_hostname, read_frame, write_frame, ClientConfig,
    ControlMessage, RouteConfig,
};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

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

/// Run one control connection until it drops; returns when the client
/// should reconnect.
async fn run_connection(config: &ClientConfig, routes: Arc<Vec<RouteConfig>>) -> bool {
    let stream = match TcpStream::connect(&config.server_addr).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot connect to {}: {e}", config.server_addr);
            return false;
        }
    };
    let conn = yamux::Connection::new(
        stream.compat(),
        yamux::Config::default(),
        yamux::Mode::Client,
    );
    let mut control = conn.control();

    // Drive the connection in the background: it must be polled for frames
    // (including our outbound control-stream SYN) to reach the socket.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<yamux::Stream>>(64);
    tokio::spawn(async move {
        use futures::StreamExt;
        let inbound = yamux::into_stream(conn);
        futures::pin_mut!(inbound);
        while let Some(item) = inbound.next().await {
            if tx.send(item.map_err(std::io::Error::other)).await.is_err() {
                break;
            }
        }
    });

    // Open the control stream and authenticate.
    let mut ctrl = match control.open_stream().await {
        Ok(s) => s.compat(),
        Err(e) => {
            eprintln!("cannot open control stream: {e}");
            return false;
        }
    };
    if write_frame(
        &mut ctrl,
        &ControlMessage::Hello {
            client_id: config.client_id.clone(),
            token: config.token.clone(),
        },
    )
    .await
    .is_err()
    {
        return false;
    }
    match tokio::time::timeout(HELLO_TIMEOUT, read_frame::<_, ControlMessage>(&mut ctrl)).await {
        Ok(Ok(ControlMessage::HelloAck)) => {}
        Ok(Ok(ControlMessage::Error { reason })) => {
            eprintln!("server rejected hello: {reason}");
            return false; // retrying will not fix a bad token, but stay alive
        }
        Ok(Ok(_)) => {
            eprintln!("unexpected message, expected hello_ack");
            return false;
        }
        _ => {
            eprintln!("no hello_ack within {HELLO_TIMEOUT:?}");
            return false;
        }
    }

    // Register the hostnames from our config (hostnames only — the backend
    // addresses never leave this client).
    let hostnames: Vec<String> = routes.iter().map(|r| normalize_hostname(&r.hostname)).collect();
    if write_frame(&mut ctrl, &ControlMessage::Register { hostnames }).await.is_err() {
        return false;
    }
    match tokio::time::timeout(HELLO_TIMEOUT, read_frame::<_, ControlMessage>(&mut ctrl)).await {
        Ok(Ok(ControlMessage::Registered { accepted, rejected })) => {
            eprintln!("registered: {accepted:?}");
            for r in &rejected {
                eprintln!("rejected {r:?}: {}", r.reason);
            }
        }
        _ => {
            eprintln!("no registered response");
            return false;
        }
    }

    // Serve request streams until the connection ends.
    loop {
        tokio::select! {
            next = rx.recv() => {
                match next {
                    Some(Ok(stream)) => {
                        tokio::spawn(handle_request(stream.compat(), routes.clone()));
                    }
                    _ => break, // connection closed or failed
                }
            }
            msg = read_frame::<_, ControlMessage>(&mut ctrl) => {
                if msg.is_err() {
                    break; // control channel closed
                }
            }
        }
    }
    eprintln!("connection to {} lost", config.server_addr);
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
        if !is_valid_hostname(&r.hostname) {
            eprintln!("invalid route hostname {:?}", r.hostname);
            std::process::exit(1);
        }
    }

    println!("jumar-client");
    println!("  server   : {}", config.server_addr);
    println!("  client_id: {}", config.client_id);
    for route in &config.routes {
        println!("  route    : {} -> {}", route.hostname, route.backend);
    }

    let routes = Arc::new(config.routes.clone());
    let mut backoff = MIN_BACKOFF;
    loop {
        run_connection(&config, routes.clone()).await;
        eprintln!("reconnecting in {backoff:?}");
        tokio::time::sleep(backoff).await;
        backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
    }
}
