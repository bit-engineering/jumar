//! jumar client — agent component.
//!
//! Connects to the edge's HTTPS port with TLS, performs the control
//! handshake (HTTP Upgrade + Bearer token + X-Jumar-Route headers, see
//! docs/PROTOCOL.md), then serves tunneled request streams by piping them
//! to the local backends. Reconnects with backoff when the connection drops.

mod backend;
mod connection;
mod handshake;
mod stream;

use std::sync::Arc;
use std::time::Duration;

use jumar_common::ClientConfig;

use connection::run_connection;

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Upper bound for a server-directed Retry-After delay (#21), so a
/// malicious server cannot park the client indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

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
