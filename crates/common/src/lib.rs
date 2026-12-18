//! Shared configuration, protocol types, and hostname matching for jumar.
//!
//! Kept in one crate so the server and client binaries can never disagree
//! about message or config shapes.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
    /// Certificates the edge terminates TLS with. Each entry covers one
    /// wildcard zone and is selected by SNI name; the first entry is the
    /// default when no SNI name matches.
    pub certificates: Vec<CertificateConfig>,
    /// Credentials of the clients allowed to register routes.
    pub clients: Vec<ClientCredential>,
}

/// One certificate: a wildcard zone plus its source — either manually
/// provisioned PEM files or ACME DNS-01. Exactly one source must be set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// Wildcard zone this certificate covers, e.g. "*.example.com".
    /// Also used to select the certificate for an incoming SNI name.
    pub zone: String,
    /// PEM certificate chain file (manual source).
    pub cert_file: Option<String>,
    /// PEM private key file (manual source).
    pub key_file: Option<String>,
    /// ACME DNS-01 source (roadmap slice 3).
    pub acme: Option<AcmeConfig>,
}

/// ACME DNS-01 settings for one certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// ACME directory URL, e.g. "https://acme-v02.api.letsencrypt.org/directory".
    pub directory_url: String,
    /// Contact email registered with the ACME account (mailto: is added).
    pub email: String,
    /// Optional extra root CA PEM to trust the ACME server itself
    /// (needed for private/test ACME servers like Pebble).
    pub ca_root_cert: Option<String>,
    /// DNS-01 hook: command invoked with JUMAR_ACME_FQDN and JUMAR_ACME_VALUE
    /// in the environment; must publish the TXT record and exit 0.
    pub dns_command: String,
    /// Where the issued certificate, key, and ACME account are cached.
    pub cache_dir: String,
}

/// A single client credential plus its authorization scope.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCredential {
    pub client_id: String,
    pub token: String,
    /// Hostnames this client may register: exact hosts ("toolb.example.com")
    /// or single-level wildcards ("*.example.com").
    pub allowed_hostnames: Vec<String>,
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
    Hello { client_id: String, token: String },
    HelloAck,
    /// Sent when the server rejects a message (e.g. bad token); the server
    /// closes the connection right after.
    Error { reason: String },
    Register { hostnames: Vec<String> },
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

/// Maximum accepted frame size (1 MiB) — control messages are tiny.
pub const MAX_FRAME_LEN: u32 = 1 << 20;

/// Write one length-prefixed JSON frame (u32 big-endian length + UTF-8 JSON).
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() as u64 > MAX_FRAME_LEN as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Read one length-prefixed JSON frame.
pub async fn read_frame<R, T>(reader: &mut R) -> std::io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = reader.read_u32().await?;
    if len > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

// ---------------------------------------------------------------------------
// Hostname matching and authorization
// ---------------------------------------------------------------------------

/// Normalize a hostname for comparison: trim, lowercase, strip trailing dot.
pub fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_lowercase()
}

/// Extract the bare hostname from an HTTP Host header value: strips an
/// optional `:port` suffix (and IPv6 brackets), then normalizes.
pub fn host_from_header(header: &str) -> String {
    let h = header.trim();
    let without_port = if let Some(rest) = h.strip_prefix('[') {
        // IPv6 literal: [::1]:8080
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        match h.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host.to_string()
            }
            _ => h.to_string(),
        }
    };
    normalize_hostname(&without_port)
}

/// Basic hostname sanity check: dot-separated labels of letters, digits and
/// hyphens (no leading/trailing hyphen), total length ≤ 253.
pub fn is_valid_hostname(host: &str) -> bool {
    let host = normalize_hostname(host);
    if host.is_empty() || host.len() > 253 || host.contains('*') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Validate an `allowed_hostnames` grant pattern: either an exact hostname
/// or a single-level wildcard `*.zone`. Anything else is a config error.
pub fn validate_pattern(pattern: &str) -> Result<(), String> {
    let p = normalize_hostname(pattern);
    if let Some(zone) = p.strip_prefix("*.") {
        if !is_valid_hostname(zone) {
            return Err(format!("invalid wildcard zone in pattern {pattern:?}"));
        }
    } else if !is_valid_hostname(&p) {
        return Err(format!("invalid hostname pattern {pattern:?}"));
    }
    Ok(())
}

/// Does `host` fall under the grant `pattern`?
///
/// - exact pattern: case-insensitive equality (trailing dot ignored)
/// - `*.zone`: exactly one DNS label in front of `zone` — the apex and
///   deeper subdomains do NOT match (same semantics as TLS wildcards)
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let p = normalize_hostname(pattern);
    let h = normalize_hostname(host);
    if let Some(zone) = p.strip_prefix("*.") {
        match h.strip_suffix(&format!(".{zone}")) {
            Some(label) => !label.is_empty() && !label.contains('.'),
            None => false,
        }
    } else {
        p == h
    }
}

/// Is `host` covered by any of the client's `allowed_hostnames` grants?
pub fn is_authorized(allowed_hostnames: &[String], host: &str) -> bool {
    allowed_hostnames.iter().any(|p| host_matches(p, host))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_is_case_insensitive_and_ignores_trailing_dot() {
        assert!(host_matches("ToolB.Example.COM.", "toolb.example.com"));
        assert!(!host_matches("toolb.example.com", "other.example.com"));
        assert!(!host_matches("toolb.example.com", "x.toolb.example.com"));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        assert!(host_matches("*.example.com", "toolb.example.com"));
        assert!(host_matches("*.example.com", "TOOLB.EXAMPLE.COM."));
        // apex does not match
        assert!(!host_matches("*.example.com", "example.com"));
        // deeper subdomains do not match
        assert!(!host_matches("*.example.com", "a.b.example.com"));
        // other zone does not match
        assert!(!host_matches("*.example.com", "toolb.other.com"));
    }

    #[test]
    fn pattern_validation() {
        assert!(validate_pattern("toolb.example.com").is_ok());
        assert!(validate_pattern("*.example.com").is_ok());
        assert!(validate_pattern("*").is_err());
        assert!(validate_pattern("*.*.example.com").is_err());
        assert!(validate_pattern("tool*.example.com").is_err());
        assert!(validate_pattern("").is_err());
        assert!(validate_pattern("-bad-.example.com").is_err());
    }

    #[test]
    fn host_header_strips_port() {
        assert_eq!(host_from_header("toolb.jumar.test:18443"), "toolb.jumar.test");
        assert_eq!(host_from_header("ToolB.Jumar.Test."), "toolb.jumar.test");
        assert_eq!(host_from_header("[::1]:8443"), "::1");
        assert_eq!(host_from_header("toolb.jumar.test"), "toolb.jumar.test");
    }

    #[test]
    fn authorization_checks_all_grants() {
        let allowed = vec![
            "toolb.example.com".to_string(),
            "*.apps.example.com".to_string(),
        ];
        assert!(is_authorized(&allowed, "toolb.example.com"));
        assert!(is_authorized(&allowed, "wiki.apps.example.com"));
        assert!(!is_authorized(&allowed, "apps.example.com"));
        // two labels in front of the zone do not match a single-level wildcard
        assert!(!is_authorized(&allowed, "x.deep.apps.example.com"));
        assert!(!is_authorized(&allowed, "evil.other.com"));
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let msg = ControlMessage::Register {
            hostnames: vec!["toolb.example.com".to_string()],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).await.unwrap();
        let back: ControlMessage = read_frame(&mut &buf[..]).await.unwrap();
        match back {
            ControlMessage::Register { hostnames } => {
                assert_eq!(hostnames, vec!["toolb.example.com".to_string()])
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }
}
