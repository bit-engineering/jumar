//! Shared configuration, protocol types, and hostname matching for jumar.
//!
//! Kept in one crate so the server and client binaries can never disagree
//! about message or config shapes.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod build_info;
pub mod config;
pub mod headers;
pub mod logging;
pub mod self_update;
pub mod startup;

/// The workspace version (bumped in the root Cargo.toml before tagging a
/// release). Used by --version and the self-update check (#37, #38).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Server-side configuration (`jumar server`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Listener table (#62): one entry per port, each with a fixed mode.
    /// The control channel is served on the sni-mode listener named by
    /// `control`. Replaces the old `https_addr` — breaking config change
    /// in 0.3.0.
    pub listeners: Vec<ListenerConfig>,
    /// Control channel address (#66): `host` or `host:port` in the same
    /// grammar as a route `edge` value (port default 443). The hostname is
    /// reserved — it dispatches to the control channel on its sni-mode
    /// listener (dispatch is by SNI, #83) and must be covered by one of
    /// the certificate zones.
    pub control: RouteKey,
    /// Certificates the edge terminates TLS with. Each entry covers one
    /// wildcard zone and is selected by SNI name. Since #83 an SNI name
    /// matching no zone is refused at the handshake (strict, #73) — there
    /// is no default-certificate fallback.
    pub certificates: Vec<CertificateConfig>,
    /// Authentication rules: token → allowed hostnames. No per-client
    /// entries — new stacks join with just a token.
    pub auth: Vec<AuthRule>,
    /// Edge hardening limits (abuse resistance). All optional — defaults
    /// suit a typical single-host setup and can be overridden per deployment.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Logging format and level (#4). Optional — human/info by default.
    #[serde(default)]
    pub log: crate::logging::LogConfig,
}

/// One edge listener (#62): a port plus its fixed routing mode.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    /// Port to bind, 1-65535.
    pub port: u16,
    /// Routing mode, fixed per port by the operator.
    pub mode: ListenerMode,
    /// Bind address; defaults to all IPv4 interfaces. Use "[::]" for
    /// dual-stack on hosts that support it, or "127.0.0.1" for local
    /// testing.
    #[serde(default = "default_listener_address")]
    pub address: String,
}

fn default_listener_address() -> String {
    "0.0.0.0".to_string()
}

impl ListenerConfig {
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }
}

/// Listener routing mode (#62, #83). Fixed per port in the server config —
/// a client requesting a mismatched mode gets a clear conflict error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerMode {
    /// TLS terminated at the edge, routed by the TLS SNI name under the
    /// (port, hostname) key (#66). The only host-routed mode; hosts the
    /// control channel on its configured port. Since #83 the edge never
    /// parses visitor HTTP — SNI is the only routing input, and unmatched
    /// SNI names are refused at the handshake (strict, #73).
    Sni,
    /// Raw TCP piped end-to-end, routed by the port-only route key
    /// (`(port, None)`, #66) — protocol v3 only (#61).
    Passthrough,
}

impl ListenerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ListenerMode::Sni => "sni",
            ListenerMode::Passthrough => "passthrough",
        }
    }
}

/// Edge hardening limits. Request-level rate limiting is intentionally NOT
/// here: the edge pipes raw bytes and routes per connection, so it never
/// sees individual requests — that is the stack's reverse proxy job.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Total deadline for reading request headers (slowloris protection).
    pub header_timeout_secs: u64,
    /// Deadline for the TLS handshake itself (slowloris at the TLS layer).
    pub tls_handshake_timeout_secs: u64,
    /// Max concurrent edge connections per source IP.
    pub max_connections_per_ip: usize,
    /// Max concurrent streams per client control connection.
    pub max_streams_per_client: usize,
    /// Control handshakes allowed per source IP per minute (token bucket).
    pub control_rate_per_min: u32,
    /// New edge connections allowed per source IP per second (token bucket).
    pub conn_rate_per_sec: u32,
    /// Bad-token failures per source IP within the window before the
    /// response changes from 401 to 429.
    pub auth_fail_threshold: u32,
    /// Window for auth-failure counting, in seconds.
    pub auth_fail_window_secs: u64,
    /// Idle timeout for piped streams: no traffic in either direction for
    /// this many seconds tears the pipe down (#22, default changed to 300
    /// in #72). 0 disables it explicitly — long-lived streams (WebSockets,
    /// downloads, SSE) are legitimate, so operators serving them can opt
    /// out. The default bounds how long a silent connection can hold a
    /// per-client stream permit (#72).
    pub stream_idle_timeout_secs: u64,
    /// Max routes accepted per control handshake (#70). The 64-header
    /// parse cap bounds this implicitly; this knob lets operators lower
    /// it. Excess routes are rejected per-route as `too_many_routes`.
    pub max_routes_per_handshake: usize,
    /// Max live owners (distinct labels) per principal (#70). A handshake
    /// that would create an owner beyond the cap is refused with 429.
    pub max_owners_per_principal: usize,
    /// Global cap on live control connections across all principals
    /// (#70 backstop): a handshake beyond the cap is refused with 429.
    pub max_control_connections: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            header_timeout_secs: 10,
            tls_handshake_timeout_secs: 10,
            max_connections_per_ip: 64,
            max_streams_per_client: 256,
            control_rate_per_min: 30,
            conn_rate_per_sec: 20,
            auth_fail_threshold: 5,
            auth_fail_window_secs: 60,
            stream_idle_timeout_secs: 300,
            max_routes_per_handshake: 64,
            max_owners_per_principal: 256,
            max_control_connections: 1024,
        }
    }
}

impl LimitsConfig {
    pub fn header_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.header_timeout_secs)
    }
    pub fn tls_handshake_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.tls_handshake_timeout_secs)
    }
    pub fn auth_fail_window(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.auth_fail_window_secs)
    }
    pub fn stream_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.stream_idle_timeout_secs)
    }
}

/// One authentication rule: a bearer token and the hostnames/ports it may
/// register (exact hosts or single-level wildcards).
///
/// Debug is hand-written (#77): the derived impl would print the plaintext
/// token — a latent leak if anyone ever logs `{config:?}`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRule {
    /// Stable principal identity (#58). Optional; defaults to the rule's
    /// position in the [[auth]] array. Do not reorder rules across a
    /// config reload — positions are principal identities then.
    pub id: Option<String>,
    pub token: String,
    pub allowed_hostnames: Vec<String>,
    /// Raw-TCP ports this principal may register (#62). Strict allowlist:
    /// only configured passthrough listener ports can be granted.
    #[serde(default)]
    pub allowed_tcp_ports: Vec<u16>,
}

impl std::fmt::Debug for AuthRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRule")
            .field("id", &self.id)
            .field("token", &"<redacted>")
            .field("allowed_hostnames", &self.allowed_hostnames)
            .field("allowed_tcp_ports", &self.allowed_tcp_ports)
            .finish()
    }
}

/// One certificate: a wildcard zone plus its PEM files. Certificates are
/// renewed by an external ACME client (acme.sh, lego, certbot, ...) and
/// picked up automatically by the file watcher (#55); native ACME was
/// removed in 0.3 (#56).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// Wildcard zone this certificate covers, e.g. "*.example.com".
    /// Also used to select the certificate for an incoming SNI name.
    pub zone: String,
    /// PEM certificate chain file.
    pub cert_file: Option<String>,
    /// PEM private key file.
    pub key_file: Option<String>,
}

/// Client-side configuration (`jumar client`).
///
/// Debug is hand-written (#77): the derived impl would print the plaintext
/// token — a latent leak if anyone ever logs `{config:?}`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// The server's address, e.g. "jumar.example.com" (port defaults to
    /// 443) or "jumar.example.com:8443". IPv6 literals use brackets:
    /// "[::1]:443" (#80). The host part is used for DNS, TCP, TLS SNI
    /// and the Host header of the control handshake.
    pub server_addr: String,
    /// This client's ownership label (sent as X-Jumar-Client). Chosen by the
    /// client; only used for route ownership on reconnect.
    pub client_id: String,
    /// Bearer token authenticating against the server's [[auth]] rules.
    pub token: String,
    /// Optional extra root CA PEM to trust the server's certificate
    /// (needed for private/test CAs; public CAs use the built-in roots).
    pub ca_cert: Option<String>,
    /// Timeout for connecting to a local backend (#22). Must be > 0.
    #[serde(default = "default_backend_connect_timeout_secs")]
    pub backend_connect_timeout_secs: u64,
    /// Logging format and level (#4). Optional — human/info by default.
    #[serde(default)]
    pub log: crate::logging::LogConfig,
    /// Routes this client serves (#66): one unified list. Each route's
    /// `edge` value is the route key — `host`, `host:port` or `:port`.
    pub routes: Vec<RouteConfig>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_addr", &self.server_addr)
            .field("client_id", &self.client_id)
            .field("token", &"<redacted>")
            .field("ca_cert", &self.ca_cert)
            .field(
                "backend_connect_timeout_secs",
                &self.backend_connect_timeout_secs,
            )
            .field("log", &self.log)
            .field("routes", &self.routes)
            .finish()
    }
}

fn default_backend_connect_timeout_secs() -> u64 {
    10
}

impl ClientConfig {
    pub fn backend_connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.backend_connect_timeout_secs)
    }
}

/// Max length of a client-chosen ownership label (#70): bounds the
/// per-connection memory an authenticated client can pin on the server.
pub const MAX_CLIENT_LABEL_LEN: usize = 128;

/// A client-chosen ownership label (X-Jumar-Client). Any non-empty value
/// up to MAX_CLIENT_LABEL_LEN bytes is allowed — internal pseudo-owners
/// are represented as `None` in the routing table, so they can never
/// collide with an external label. Header safety is enforced: no CR/LF
/// or other control characters.
pub fn is_valid_client_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_CLIENT_LABEL_LEN
        && !label.chars().any(|c| c.is_control())
}

/// Parse a numeric port string; must be 1-65535. `addr` is the full
/// address, used for the error message.
pub(crate) fn parse_port(addr: &str, port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid address {addr:?}: port must be numeric"));
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("invalid address {addr:?}: port must be 1-65535")),
        Ok(p) => Ok(p),
    }
}

/// Split a `host[:port]` server address; the port defaults to 443.
/// Strict: a malformed port is an error, never a silent fallback — a
/// typo'd port must fail at startup, not connect to the wrong port or
/// loop on DNS errors forever.
///
/// IPv6 literals use the bracket form (#80): `[::1]:443` → `("::1", 443)`,
/// `[::1]` → `("::1", 443)`. A bare IPv6 address is rejected with a clear
/// message — its colons make host/port splitting ambiguous.
pub fn parse_server_addr(addr: &str) -> Result<(String, u16), String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("invalid server_addr {addr:?}: missing ']'"));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(format!("invalid server_addr {addr:?}: empty host"));
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(addr, p)?
        } else {
            return Err(format!(
                "invalid server_addr {addr:?}: expected ':port' after ']'"
            ));
        };
        return Ok((host.to_string(), port));
    }
    if addr.matches(':').count() > 1 {
        return Err(format!(
            "invalid server_addr {addr:?}: IPv6 addresses must be bracketed, e.g. [::1]:443"
        ));
    }
    match addr.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(format!("invalid server_addr {addr:?}: empty host"));
            }
            Ok((host.to_string(), parse_port(addr, port)?))
        }
        None => {
            if addr.is_empty() {
                return Err("invalid server_addr: empty address".to_string());
            }
            Ok((addr.to_string(), 443))
        }
    }
}

/// One route (#66): an edge address mapped to a local backend.
///
/// Client-side only — never sent over the wire in this form. The route
/// identity is the [`RouteKey`] in `edge`; the backend address stays in
/// the client's config. The same `[[routes]]` list covers host routes
/// (`edge = "toolb.example.com:443"`) and port-only passthrough routes
/// (`edge = ":25"`).
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Edge-side address of this route: `host`, `host:port` or `:port`
    /// (port-only). Same grammar as the `X-Jumar-Route` handshake header;
    /// the port defaults to 443. Parsed into a [`RouteKey`] at
    /// deserialization — malformed values fail the config load.
    pub edge: RouteKey,
    /// Local backend, e.g. "127.0.0.1:3000".
    pub backend: String,
    /// PROXY protocol header prepended to the backend connection (#52):
    /// off | v1 | v2 | v2-ssl. The legacy bool keeps working:
    /// `proxy_protocol = true` means v1. Default off — backends that don't
    /// expect a PROXY line would reject it with 400.
    #[serde(default)]
    pub proxy_protocol: ProxyMode,
}

/// Per-route PROXY protocol emission mode (#52). Client→backend interface
/// only — not part of the server↔client wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyMode {
    #[default]
    Off,
    V1,
    V2,
    /// v2 with the PP2_CLIENT_SSL TLV: "visitor→edge was TLS, edge→backend
    /// is plaintext". The flag is set only when the stream frame says the
    /// edge terminated the visitor's TLS (#61) — over passthrough listeners
    /// it stays off because the backend terminates TLS itself.
    V2Ssl,
}

impl ProxyMode {
    pub fn is_off(&self) -> bool {
        matches!(self, ProxyMode::Off)
    }
}

impl<'de> Deserialize<'de> for ProxyMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bool(bool),
            Str(String),
        }
        match Repr::deserialize(d)? {
            // Legacy configs: the bool opt-in meant v1.
            Repr::Bool(false) => Ok(ProxyMode::Off),
            Repr::Bool(true) => Ok(ProxyMode::V1),
            Repr::Str(s) => match s.as_str() {
                "off" => Ok(ProxyMode::Off),
                "v1" => Ok(ProxyMode::V1),
                "v2" => Ok(ProxyMode::V2),
                "v2-ssl" => Ok(ProxyMode::V2Ssl),
                _ => Err(serde::de::Error::custom(format!(
                    "invalid proxy_protocol {s:?}: expected off|v1|v2|v2-ssl (or legacy true/false)"
                ))),
            },
        }
    }
}

impl Serialize for ProxyMode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            ProxyMode::Off => "off",
            ProxyMode::V1 => "v1",
            ProxyMode::V2 => "v2",
            ProxyMode::V2Ssl => "v2-ssl",
        })
    }
}

// ---------------------------------------------------------------------------
// Stream framing (see docs/PROTOCOL.md)
// ---------------------------------------------------------------------------

/// Control protocol version negotiated via the HTTP Upgrade header.
/// v1: stream-open frame is a plain hostname string (no visitor metadata).
/// v2: stream-open frame is a [`StreamHello`] object with the visitor address.
/// v3: stream-open frame is a [`StreamOpenV3`] object; adds raw-TCP
///     passthrough routes (#61).
pub const CONTROL_PROTOCOL_V1: &str = "jumar-control-v1";
pub const CONTROL_PROTOCOL_V2: &str = "jumar-control-v2";
pub const CONTROL_PROTOCOL_V3: &str = "jumar-control-v3";

/// The negotiated control-channel version. It determines the stream-open
/// frame type for ALL streams on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlVersion {
    V1,
    V2,
    V3,
}

impl ControlVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            ControlVersion::V1 => CONTROL_PROTOCOL_V1,
            ControlVersion::V2 => CONTROL_PROTOCOL_V2,
            ControlVersion::V3 => CONTROL_PROTOCOL_V3,
        }
    }
}

/// Frame the server sends first on every request stream (protocol v2):
/// the route hostname plus the visitor's address as seen by the edge.
/// The visitor address is server-authoritative (TLS peer), never
/// client-supplied — it feeds PROXY protocol / X-Forwarded-For at the client.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct StreamHello {
    pub hostname: String,
    /// Visitor address as "ip:port" (IPv6 bracketed), e.g. "203.0.113.7:51234".
    pub peer: String,
}

/// Frame the server sends first on every request stream (protocol v1):
/// just the route hostname. Kept for rolling upgrades from 0.1.x clients.
pub type StreamHelloV1 = String;

/// Frame the server sends first on every request stream (protocol v3, #61).
/// Carries only edge-side facts — what the visitor connected to at the
/// edge. Backend addresses never leave the client: the client maps the
/// route identity (hostname, or port when no hostname is present) to its
/// configured backend locally. The fields are independent so all listener
/// modes compose orthogonally (sni, passthrough, future http):
///
/// | mode         | port | hostname    | tls_terminated |
/// |--------------|------|-------------|----------------|
/// | sni          | 443  | SNI         | true           |
/// | passthrough  | 2525 | —           | false          |
/// | http (future)| 80   | Host header | false          |
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct StreamOpenV3 {
    /// Edge port the visitor connected to. Doubles as the route identifier
    /// for port-based routes and as the PROXY destination port.
    pub port: u16,
    /// Hostname when the listener routes by host (Host header or SNI);
    /// absent for pure port forwarding (passthrough).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Visitor address as "ip:port" (IPv6 bracketed), server-authoritative.
    pub peer: String,
    /// Whether the edge terminated the visitor's TLS session — decides
    /// whether the payload is plaintext and whether the client may inject
    /// a PROXY line / set the PROXY v2 SSL flag.
    pub tls_terminated: bool,
}

/// Routing key (#66): the edge port plus the optional hostname. Every
/// route — host-routed or port-only — is keyed by this pair, in the
/// server's routing table and in the client's route list. Exact lookup
/// only: no fallback, no any-port wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub port: u16,
    pub hostname: Option<String>,
}

impl RouteKey {
    /// Canonical form: hostname normalized (case, trailing dot) so
    /// lookups, conflict checks and ownership comparisons use one form.
    pub fn normalized(&self) -> RouteKey {
        RouteKey {
            port: self.port,
            hostname: self.hostname.as_ref().map(|h| normalize_hostname(h)),
        }
    }
}

/// Port for host routes without an explicit port (#66): 443 was the only
/// server port when host-only routing existed.
pub const DEFAULT_ROUTE_PORT: u16 = 443;

/// Parse an `edge` config value / `X-Jumar-Route` header value (#66):
/// - `host`       → host route, port 443 (legacy v1/v2 form)
/// - `host:port`  → host route on an explicit port
/// - `:port`      → port-only route (leading colon mandatory, so bare
///   numeric strings stay hostnames)
///
/// Syntactic only — hostname validity is checked by config/registration
/// validation. Errors are clear and fail fast.
pub fn parse_edge(value: &str) -> Result<RouteKey, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("empty route value".to_string());
    }
    match value.rsplit_once(':') {
        None => Ok(RouteKey {
            port: DEFAULT_ROUTE_PORT,
            hostname: Some(value.to_string()),
        }),
        Some((host, port)) => {
            if port.is_empty() {
                return Err(format!("missing port after ':' in {value:?}"));
            }
            let port: u16 = port
                .parse()
                .map_err(|_| format!("invalid port {port:?} in {value:?}"))?;
            if port == 0 {
                return Err(format!("port must be 1-65535 in {value:?}"));
            }
            let hostname = if host.is_empty() {
                None
            } else {
                Some(host.to_string())
            };
            Ok(RouteKey { port, hostname })
        }
    }
}

/// Format a key back to its canonical edge/header form: `host:port` or
/// `:port`. Host routes always carry the explicit port.
pub fn format_edge(key: &RouteKey) -> String {
    match &key.hostname {
        Some(host) => format!("{host}:{}", key.port),
        None => format!(":{}", key.port),
    }
}

impl<'de> Deserialize<'de> for RouteKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_edge(&s).map_err(serde::de::Error::custom)
    }
}

/// Maximum accepted frame size (1 MiB) — the per-stream hostname header is tiny.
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

/// Basic hostname sanity check: dot-separated labels of letters, digits and
/// hyphens (no leading/trailing hyphen), each label ≤ 63 bytes (the DNS
/// limit — a longer label can never resolve, #80), total length ≤ 253.
pub fn is_valid_hostname(host: &str) -> bool {
    let host = normalize_hostname(host);
    if host.is_empty() || host.len() > 253 || host.contains('*') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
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

/// Lookup key for the token → principal table (#58): hex SHA-256 of the
/// token. Raw tokens never appear in map keys or debug output.
pub fn token_key(token: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The principal id of an auth rule (#58): the explicit `id` if set,
/// otherwise the rule's position in the [[auth]] array as a string.
pub fn principal_id(rule: &AuthRule, index: usize) -> String {
    rule.id.clone().unwrap_or_else(|| index.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_version_as_str_matches_constants() {
        assert_eq!(ControlVersion::V1.as_str(), CONTROL_PROTOCOL_V1);
        assert_eq!(ControlVersion::V2.as_str(), CONTROL_PROTOCOL_V2);
        assert_eq!(ControlVersion::V3.as_str(), CONTROL_PROTOCOL_V3);
    }

    #[test]
    fn stream_open_v3_hostname_frame_roundtrip() {
        let frame = StreamOpenV3 {
            port: 443,
            hostname: Some("toolb.example.com".into()),
            peer: "203.0.113.7:51234".into(),
            tls_terminated: true,
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert_eq!(
            json,
            r#"{"port":443,"hostname":"toolb.example.com","peer":"203.0.113.7:51234","tls_terminated":true}"#
        );
        assert_eq!(serde_json::from_str::<StreamOpenV3>(&json).unwrap(), frame);
    }

    #[test]
    fn stream_open_v3_passthrough_frame_omits_hostname() {
        let frame = StreamOpenV3 {
            port: 2525,
            hostname: None,
            peer: "203.0.113.7:51234".into(),
            tls_terminated: false,
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert_eq!(
            json,
            r#"{"port":2525,"peer":"203.0.113.7:51234","tls_terminated":false}"#
        );
        assert_eq!(serde_json::from_str::<StreamOpenV3>(&json).unwrap(), frame);
    }

    #[test]
    fn edge_grammar_parses_all_forms() {
        assert_eq!(
            parse_edge("toolb.example.com").unwrap(),
            RouteKey {
                port: 443,
                hostname: Some("toolb.example.com".into())
            }
        );
        assert_eq!(
            parse_edge("toolb.example.com:8443").unwrap(),
            RouteKey {
                port: 8443,
                hostname: Some("toolb.example.com".into())
            }
        );
        assert_eq!(
            parse_edge(":25").unwrap(),
            RouteKey {
                port: 25,
                hostname: None
            }
        );
        assert_eq!(
            parse_edge("  toolb.example.com:443 ").unwrap(),
            RouteKey {
                port: 443,
                hostname: Some("toolb.example.com".into())
            }
        );
    }

    #[test]
    fn edge_grammar_errors_are_clear() {
        for bad in [
            "",
            "   ",
            "host:",
            ":",
            ":abc",
            ":0",
            "host:0",
            "host:99999",
            "a:b:c",
        ] {
            assert!(parse_edge(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn edge_format_roundtrip() {
        for s in ["toolb.example.com:8443", ":25", "toolb.example.com:443"] {
            assert_eq!(format_edge(&parse_edge(s).unwrap()), s);
        }
        // Bare host canonicalizes to the explicit port.
        assert_eq!(
            format_edge(&parse_edge("toolb.example.com").unwrap()),
            "toolb.example.com:443"
        );
    }

    #[test]
    fn token_key_is_hex_sha256() {
        // SHA-256("abc") — well-known test vector.
        assert_eq!(
            token_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn principal_id_prefers_explicit_id() {
        let mut rule = AuthRule {
            id: None,
            token: "t".into(),
            allowed_hostnames: vec![],
            allowed_tcp_ports: vec![],
        };
        assert_eq!(principal_id(&rule, 3), "3");
        rule.id = Some("mail-stack".into());
        assert_eq!(principal_id(&rule, 3), "mail-stack");
    }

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
        // #80: DNS labels are at most 63 bytes — longer can never resolve.
        assert!(validate_pattern(&format!("{}.example.com", "a".repeat(63))).is_ok());
        assert!(validate_pattern(&format!("{}.example.com", "a".repeat(64))).is_err());
        assert!(validate_pattern(&format!("*.{}", "a".repeat(64))).is_err());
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

    #[test]
    fn client_labels() {
        assert!(is_valid_client_label("stack-a"));
        assert!(is_valid_client_label("__control__")); // allowed — None owner can never collide
        assert!(is_valid_client_label("anything at all"));
        assert!(!is_valid_client_label(""));
        assert!(!is_valid_client_label("bad\r\nheader"));
        // #70: length cap
        assert!(is_valid_client_label(&"a".repeat(MAX_CLIENT_LABEL_LEN)));
        assert!(!is_valid_client_label(
            &"a".repeat(MAX_CLIENT_LABEL_LEN + 1)
        ));
    }

    #[test]
    fn server_addr_parses_and_defaults_to_443() {
        assert_eq!(
            parse_server_addr("jumar.example.com").unwrap(),
            ("jumar.example.com".to_string(), 443)
        );
        assert_eq!(
            parse_server_addr("jumar.example.com:8443").unwrap(),
            ("jumar.example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_server_addr("127.0.0.1:17100").unwrap(),
            ("127.0.0.1".to_string(), 17100)
        );
        // #80: bracketed IPv6 literals
        assert_eq!(
            parse_server_addr("[::1]:8443").unwrap(),
            ("::1".to_string(), 8443)
        );
        assert_eq!(
            parse_server_addr("[::1]").unwrap(),
            ("::1".to_string(), 443)
        );
        assert_eq!(
            parse_server_addr("[2001:db8::1]:443").unwrap(),
            ("2001:db8::1".to_string(), 443)
        );
        // Bare IPv6 is rejected with a clear message, not misparsed.
        assert!(parse_server_addr("::1").unwrap_err().contains("bracketed"));
        assert!(parse_server_addr("::1:443")
            .unwrap_err()
            .contains("bracketed"));
        assert!(parse_server_addr("[::1")
            .unwrap_err()
            .contains("missing ']'"));
        assert!(parse_server_addr("[]:443")
            .unwrap_err()
            .contains("empty host"));
        assert!(parse_server_addr("[::1]x")
            .unwrap_err()
            .contains("expected ':port'"));
    }

    #[test]
    fn server_addr_rejects_malformed_ports() {
        for bad in [
            "jumar.example.com:99999", // out of u16 range — no silent 443 fallback
            "jumar.example.com:44m",   // non-numeric
            "jumar.example.com:0",     // port zero
            "jumar.example.com:",      // empty port
            ":443",                    // empty host
            "",                        // empty address
        ] {
            assert!(parse_server_addr(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &"toolb.example.com".to_string())
            .await
            .unwrap();
        let back: String = read_frame(&mut &buf[..]).await.unwrap();
        assert_eq!(back, "toolb.example.com");

        let hello = StreamHello {
            hostname: "toolb.example.com".to_string(),
            peer: "203.0.113.7:51234".to_string(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &hello).await.unwrap();
        let back: StreamHello = read_frame(&mut &buf[..]).await.unwrap();
        assert_eq!(back, hello);
    }
}
