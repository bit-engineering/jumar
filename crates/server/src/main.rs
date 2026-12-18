//! jumar server — edge component.
//!
//! MVP status: parses and validates its configuration, then exits.
//! See docs/ROADMAP.md for the implementation slices.

use jumar_common::ServerConfig;

#[tokio::main]
async fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "server.toml".to_string());

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("cannot read config {path}: {e}");
        std::process::exit(1);
    });

    let config: ServerConfig = toml::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    });

    println!("jumar-server");
    println!("  https_addr : {}", config.https_addr);
    println!("  control    : {}", config.control_addr);
    println!("  certificate: {}", config.acme.certificate);
    println!("  clients    : {}", config.clients.len());

    // TODO(roadmap #1): TLS termination with the wildcard certificate.
    // TODO(roadmap #2): control listener, routing table, client registration.
}
