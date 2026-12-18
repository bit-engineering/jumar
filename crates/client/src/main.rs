//! jumar client — agent component.
//!
//! MVP status: parses and validates its configuration, then exits.
//! See docs/ROADMAP.md for the implementation slices.

use jumar_common::ClientConfig;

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

    println!("jumar-client");
    println!("  server   : {}", config.server_addr);
    println!("  client_id: {}", config.client_id);
    for route in &config.routes {
        println!("  route    : {} -> {}", route.hostname, route.backend);
    }

    // TODO(roadmap #1): dial out, authenticate, register routes.
    // TODO(roadmap #2): reconnect with backoff, stream forwarding.
}
