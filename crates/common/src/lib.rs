//! Shared configuration and protocol types for jumar.
//!
//! Kept in one crate so the server and client binaries can never disagree
//! about message or config shapes.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Server-side configuration (`jumar server`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the HTTPS edge listens on, e.g. "0.0.0.0:443".
    pub https_addr: String,
    /// Address clients dial to establish their control connection,
    /// e.g. "0.0.0.0:7100".
    pub control_addr: String,
    /// ACME settings for the wildcard certificate.
    pub acme: AcmeConfig,
    /// Credentials of the clients allowed to register routes.
    pub clients: Vec<ClientCredential>,
}

/// ACME / certificate settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Wildcard name to request, e.g. "*.example.com".
    pub certificate: String,
    /// DNS provider account used for the DNS-01 challenge.
    pub dns_provider: String,
    /// Path or reference to the DNS provider credential.
    pub dns_credential_ref: String,
    /// Email for expiry notifications.
    pub email: String,
}

/// A single client credential.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCredential {
    pub client_id: String,
    pub token: String,
}

/// Client-side configuration (`jumar client`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// The server's control address, e.g. "edge.example.com:7100".
    pub server_addr: String,
    pub client_id: String,
    pub token: String,
    /// Routes this client serves.
    pub routes: Vec<RouteConfig>,
}

/// One route: a public hostname mapped to a local backend.
///
/// Client-side only — never sent over the wire. The server's routing table
/// is hostname → client; the backend address stays in the client's config.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Public hostname this client answers for, e.g. "toolb.example.com".
    pub hostname: String,
    /// Local backend, e.g. "127.0.0.1:3000".
    pub backend: String,
}

// ---------------------------------------------------------------------------
// Control protocol messages (see docs/PROTOCOL.md)
// ---------------------------------------------------------------------------

/// Length-prefixed JSON control message between client and server.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        client_id: String,
        token: String,
    },
    HelloAck,
    Register {
        hostnames: Vec<String>,
    },
    Registered {
        accepted: Vec<String>,
        rejected: Vec<RejectedRoute>,
    },
}

/// A route the server refused to register.
#[derive(Debug, Serialize, Deserialize)]
pub struct RejectedRoute {
    pub hostname: String,
    pub reason: String,
}
