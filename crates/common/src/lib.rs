//! Shared configuration, protocol types, and hostname matching for jumar.
//!
//! Kept in one crate so the server and client binaries can never disagree
//! about message or config shapes.

use serde::{Deserialize, Serialize};

pub mod build_info;
pub mod config;
pub mod control;
pub mod fsutil;
pub mod headers;
pub mod logging;
pub mod pipe;
pub mod prefixed;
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
    /// Admission policy (#147/#149/#176 step 3): whether this listener
    /// may dispatch visitor routes. Defaults to `data_capped`.
    #[serde(default)]
    pub admission: AdmissionPolicy,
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
    /// (`(port, None)`, #66).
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

/// Edge admission policy (#147/#149, #176 step 3): whether a listener
/// may dispatch visitor routes. The pre-dispatch budget is the same on
/// both policies (per-IP conn guard + handshake-phase guards, #176
/// step 3) — the policy decides what dispatch may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionPolicy {
    /// Shared listener (default): visitor routes are dispatched — the
    /// data permit is acquired at dispatch, post-SNI, and held for the
    /// visitor connection's lifetime (#176 step 3). Control connections
    /// never touch the data cap, so a visitor flood holding every data
    /// slot cannot block client reconnects (#130). Pre-auth control
    /// handshakes hold handshake-phase slots until the post-auth swap.
    #[default]
    DataCapped,
    /// Dedicated control listener: visitor dispatch is refused (config
    /// and snapshot validation already prevent visitor routes here,
    /// #174). Pre-auth handshakes hold only handshake-phase slots — a
    /// per-IP cap (limits-derived, 2× expected_clients) plus a global
    /// backstop (limits-derived, 256× expected_clients) — and the real control
    /// permit is acquired only after auth, at the post-auth swap
    /// (#169): unauthenticated peers can never spend authenticated
    /// control slots. Only valid on sni-mode listeners.
    ControlOnly,
}

impl AdmissionPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            AdmissionPolicy::DataCapped => "data_capped",
            AdmissionPolicy::ControlOnly => "control_only",
        }
    }
}

/// Edge hardening limits (#176 step 4: KNOB DERIVATION). Three base
/// knobs — expected_clients (C), expected_visitors_per_client (V),
/// expected_routes_per_client (R) — derive every concurrency cap;
/// only protocol-semantic times, abuse rates and the auth throttle
/// stay explicit. Fewer knobs means fewer operator-misconfiguration
/// opportunities. Request-level rate limiting is intentionally NOT
/// here: the edge pipes raw bytes and routes per connection, so it
/// never sees individual requests — that is the stack's reverse
/// proxy job.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// ONE total deadline for the whole pre-auth handshake phase —
    /// TLS handshake PLUS upgrade-header read — merged from the former
    /// header_timeout_secs + tls_handshake_timeout_secs (#176 step 4).
    /// One total deadline, not per-phase, so a slowloris drip cannot
    /// get 2× the time by splitting across phases. Also used for the
    /// post-upgrade Hello/control-stream wait and as the per-write
    /// backpressure deadline of handshake responses. Must be > 0.
    pub handshake_timeout_secs: u64,
    /// Base knob C: the number of client connections this server
    /// expects (across all tokens). Derives the control-plane caps
    /// (see the derived getters below). Default 32.
    pub expected_clients: usize,
    /// Base knob V: the number of concurrent visitors each client
    /// route set expects. Derives the visitor/data-plane caps. The
    /// CLIENT config has the same knob and derives its inbound caps
    /// from its own V. Default 64.
    pub expected_visitors_per_client: usize,
    /// Base knob R: the number of routes each client expects to
    /// register. Derives max_routes_per_snapshot (4×R). Default 16.
    pub expected_routes_per_client: usize,
    /// Control handshakes allowed per source IP per minute (token
    /// bucket). Explicit: abuse semantics, not capacity.
    pub control_rate_per_min: u32,
    /// New edge connections allowed per source IP per second (token
    /// bucket). Explicit: abuse semantics, not capacity.
    pub conn_rate_per_sec: u32,
    /// Bad-token failures per source IP within the window before the
    /// response changes from 401 to 429. Explicit: abuse semantics.
    pub auth_fail_threshold: u32,
    /// Window for auth-failure counting, in seconds.
    pub auth_fail_window_secs: u64,
    /// Idle timeout for piped streams: no traffic in either direction for
    /// this many seconds tears the pipe down (#22, default changed to 300
    /// in #72). 0 disables it explicitly — long-lived streams (WebSockets,
    /// downloads, SSE) are legitimate, so operators serving them can opt
    /// out. The default bounds how long a silent connection can hold a
    /// per-client stream permit (#72). Protocol-semantic, stays explicit.
    pub stream_idle_timeout_secs: u64,
    /// Liveness timeout of the v4 control channel (#91/#181): the ping
    /// interval is timeout/3; no Pong within the timeout declares the peer
    /// dead. The arbitration response deadline starts at actual probe
    /// transmission and the HelloAck wait hint is 4× this timeout. Worst-case
    /// visitor outage on a silently-dead path is ~4× this timeout (a clean
    /// TCP death purges instantly). Protocol-semantic, stays explicit.
    pub liveness_timeout_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            handshake_timeout_secs: 10,
            expected_clients: 32,
            expected_visitors_per_client: 64,
            expected_routes_per_client: 16,
            control_rate_per_min: 30,
            conn_rate_per_sec: 20,
            auth_fail_threshold: 5,
            auth_fail_window_secs: 60,
            stream_idle_timeout_secs: 300,
            liveness_timeout_secs: 15,
        }
    }
}

/// Derived caps (#176 step 4). All saturating — config validation
/// bounds the base knobs so the derived values fit their consumers
/// (semaphore permits, u32 machine config); saturation is defense in
/// depth, never the expected path.
impl LimitsConfig {
    /// Max concurrent edge connections per source IP: 2×V.
    pub fn max_connections_per_ip(&self) -> usize {
        self.expected_visitors_per_client.saturating_mul(2)
    }
    /// Max concurrent streams per client control connection: 4×V.
    pub fn max_streams_per_client(&self) -> usize {
        self.expected_visitors_per_client.saturating_mul(4)
    }
    /// #201: max concurrent streams per source IP WITHIN one client
    /// connection: max(4, V/8), capped at pool−1 (#228) — one source can
    /// never fill the shared per-client pool alone, so idle passthrough
    /// streams cannot starve the client's other routes. At V=1 the raw
    /// max(4, V/8) equalled the whole 4×V pool; the cap restores the
    /// invariant there (per-source 3 of 4). All other V are unchanged.
    pub fn max_streams_per_ip_per_client(&self) -> usize {
        (self.expected_visitors_per_client / 8)
            .max(4)
            .min(self.max_streams_per_client().saturating_sub(1))
    }
    /// Max routes accepted per RouteSnapshot: 4×R. Excess routes are
    /// rejected per-route as `too_many_routes` (ErrorCode::RouteLimit).
    pub fn max_routes_per_snapshot(&self) -> usize {
        self.expected_routes_per_client.saturating_mul(4)
    }
    /// Max live owners (distinct labels) per principal: 8×C. A Hello
    /// beyond the cap is refused with `Result{OwnerCapExceeded}` + close.
    pub fn max_owners_per_principal(&self) -> usize {
        self.expected_clients.saturating_mul(8)
    }
    /// Global cap on live control connections across all principals:
    /// 8×C — a handshake beyond the cap is refused with 429.
    pub fn max_control_connections(&self) -> usize {
        self.expected_clients.saturating_mul(8)
    }
    /// Per-principal cap on live control connections: 2×C — counts
    /// pre-Hello connections too, so one token cannot park the global
    /// slots with connections that never send a Hello (#129/#154).
    pub fn max_control_connections_per_principal(&self) -> usize {
        self.expected_clients.saturating_mul(2)
    }
    /// Global cap on concurrently live VISITOR connections: 16×C×V
    /// (16× the expected concurrent visitor load). Acquired at visitor
    /// dispatch (post-SNI), never by control connections (#176 step 3).
    pub fn max_data_connections(&self) -> usize {
        self.expected_clients
            .saturating_mul(self.expected_visitors_per_client)
            .saturating_mul(16)
    }
    /// Global backstop on PRE-DISPATCH handshakes across all listeners:
    /// 256×C = 128× the per-IP handshake cap, preserving the pre-0.5
    /// fill ratio (128 distinct /64s; with the hierarchical limiter
    /// multipliers [1,4,16] that is 32 /56s or 8 /48s — decision 6's
    /// "many distinct /48s"). Acquired at accept, released at the
    /// dispatch swap (visitor) or post-auth swap (control).
    pub fn max_control_handshakes(&self) -> usize {
        self.expected_clients.saturating_mul(256)
    }
    /// Per-IP cap on the pre-dispatch handshake phase: 2×C — covers
    /// same-IP boot bursts (the docker-host case: ~C clients from one
    /// IP starting together drain in ~2 batches). One shared limiter
    /// for all listeners (the former per-listener knob is gone).
    pub fn max_handshakes_per_ip(&self) -> usize {
        self.expected_clients.saturating_mul(2)
    }

    pub fn handshake_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.handshake_timeout_secs)
    }
    pub fn auth_fail_window(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.auth_fail_window_secs)
    }
    pub fn stream_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.stream_idle_timeout_secs)
    }
    pub fn liveness_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.liveness_timeout_secs)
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
    /// Plaintext token (#58). Exactly one of `token` / `token_sha256`
    /// must be set (#211); an absent or empty `token` means "use the
    /// hash". The server only ever needs the SHA-256 at runtime.
    #[serde(default)]
    pub token: String,
    /// SHA-256 hex of the token (#211) — configure this instead of
    /// `token` to keep the plaintext out of the server config. Print
    /// with `openssl dgst -sha256`. 64 hex characters, case-insensitive
    /// (normalized to lowercase for lookup). Client configs still hold
    /// the plaintext (the client needs the secret for the Bearer
    /// credential) — this hardening is server-side only.
    #[serde(default)]
    pub token_sha256: Option<String>,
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
            .field(
                "token_sha256",
                &self.token_sha256.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_hostnames", &self.allowed_hostnames)
            .field("allowed_tcp_ports", &self.allowed_tcp_ports)
            .finish()
    }
}

impl AuthRule {
    /// Lookup key for the token → principal table (#58, #211): the
    /// configured hash (normalized to lowercase) or the SHA-256 of the
    /// plaintext token. Call after config validation, which enforces
    /// exactly one of `token` / `token_sha256` and the hash format.
    pub fn lookup_key(&self) -> String {
        match &self.token_sha256 {
            Some(h) => h.to_ascii_lowercase(),
            None => token_key(&self.token),
        }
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
    /// This client's ownership label (sent in the v4 Hello message). Chosen
    /// by the client; part of the (principal, client_id) owner key (#58).
    pub client_id: String,
    /// Bearer token authenticating against the server's [[auth]] rules.
    pub token: String,
    /// Optional extra root CA PEM to trust the server's certificate
    /// (needed for private/test CAs; public CAs use the built-in roots).
    pub ca_cert: Option<String>,
    /// Trust ONLY the configured `ca_cert` CA, dropping the built-in
    /// public roots (#212). Requires `ca_cert`. Meaningful for private
    /// CAs (incl. the demo quickstart); no effect on public-CA
    /// deployments, whose CA is already a public root. This restricts
    /// trust to the CA — it does not pin the server key, so cert
    /// renewal keeps working.
    #[serde(default)]
    pub ca_cert_only: bool,
    /// Timeout for connecting to a local backend (#22). Must be > 0.
    #[serde(default = "default_backend_connect_timeout_secs")]
    pub backend_connect_timeout_secs: u64,
    /// Liveness timeout of the v4 control channel (#114): ping interval
    /// is timeout/3; no Pong within the timeout declares the server
    /// dead. Must be > 0. NOT negotiated with the server — the operator
    /// aligns it with the server's limits.liveness_timeout_secs.
    #[serde(default = "default_liveness_timeout_secs")]
    pub liveness_timeout_secs: u64,
    /// Idle timeout of the backend pipe (#128): no bytes in either
    /// direction for this many seconds tears the stream down, so a
    /// malicious server cannot park request tasks/backend sockets
    /// indefinitely. Mirrors the server's limits.stream_idle_timeout_secs
    /// (#22). Default 300 s; 0 opts out explicitly (long-lived streams:
    /// WebSockets, downloads, SSE).
    #[serde(default = "default_stream_idle_timeout_secs")]
    pub stream_idle_timeout_secs: u64,
    /// Base knob V (client side): the number of concurrent visitors
    /// this client expects across its routes (#176 step 4). Derives
    /// the inbound data-plane caps (see the derived getters below) —
    /// the same knob name as the server's limits, each side derives
    /// from its own value. Default 64 (derives 256 streams / 512 per
    /// second, ≈ the pre-0.5 defaults of 256 / 500).
    #[serde(default = "default_expected_visitors_per_client")]
    pub expected_visitors_per_client: usize,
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
            .field("liveness_timeout_secs", &self.liveness_timeout_secs)
            .field("stream_idle_timeout_secs", &self.stream_idle_timeout_secs)
            .field(
                "expected_visitors_per_client",
                &self.expected_visitors_per_client,
            )
            .field("log", &self.log)
            .field("routes", &self.routes)
            .finish()
    }
}

fn default_backend_connect_timeout_secs() -> u64 {
    10
}

fn default_liveness_timeout_secs() -> u64 {
    // Matches machine::Config::default() and the server's
    // limits.liveness_timeout_secs default (#114).
    15
}

fn default_stream_idle_timeout_secs() -> u64 {
    // Matches the server's limits.stream_idle_timeout_secs default (#22/#72).
    300
}

/// Default base knob V (client side) (#176 step 4) — 64, deriving
/// 256 inbound streams / 512 per second (≈ the pre-0.5 defaults).
fn default_expected_visitors_per_client() -> usize {
    64
}

impl ClientConfig {
    pub fn backend_connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.backend_connect_timeout_secs)
    }

    pub fn liveness_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.liveness_timeout_secs)
    }

    pub fn stream_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.stream_idle_timeout_secs)
    }

    /// Derived cap on concurrently live inbound (visitor) streams per
    /// control connection: 4×V (#107/#137, #176 step 4). Bounds what a
    /// malicious server can pin (buffers, tasks, backend sockets); the
    /// effective end-to-end limit is min(server-derived pool, this).
    pub fn max_inbound_streams(&self) -> usize {
        self.expected_visitors_per_client.saturating_mul(4)
    }

    /// Derived sustained rate limit for inbound (data-plane) stream
    /// opens: 8×V per second (#167/#196, #176 step 4); the burst
    /// allowance equals max_inbound_streams(). Bounds what a MALICIOUS
    /// SERVER can churn (tasks, backend dials, logs) — the concurrency
    /// cap alone does not bound the RATE. Sized so honest visitor
    /// churn cannot starve legitimate visitors while still bounding a
    /// compromised server's churn.
    pub fn max_inbound_streams_per_sec(&self) -> u64 {
        u64::try_from(self.expected_visitors_per_client)
            .unwrap_or(u64::MAX)
            .saturating_mul(8)
    }
}

/// Max length of a client-chosen ownership label (#70): bounds the
/// per-connection memory an authenticated client can pin on the server.
pub const MAX_CLIENT_LABEL_LEN: usize = 128;

/// A client-chosen ownership label (sent in the v4 `Hello` message;
/// pre-v4 it was the X-Jumar-Client header). Any non-empty value
/// up to MAX_CLIENT_LABEL_LEN bytes is allowed — internal pseudo-owners
/// are represented as `None` in the routing table, so they can never
/// collide with an external label. Header safety is enforced: no CR/LF
/// or other control characters. #141: also rejects the log-unsafe
/// Unicode ranges (bidi controls, line separators, zero-width chars) —
/// labels reach `{:?}` log paths, and Debug escaping does not cover
/// those categories either.
pub fn is_valid_client_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_CLIENT_LABEL_LEN
        && !label
            .chars()
            .any(|c| c.is_control() || crate::logging::is_log_unsafe_char(c))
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
    /// (port-only). Same grammar as the v4 RouteSnapshot identity; the port
    /// defaults to 443. Parsed into a [`RouteKey`] at deserialization —
    /// malformed values fail the config load.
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
// Wire protocol version (see docs/PROTOCOL.md)
// ---------------------------------------------------------------------------

/// Control protocol version negotiated via the HTTP Upgrade header.
/// v4 (#91/#100): protobuf control channel on a dedicated client-opened
/// yamux stream; protobuf StreamOpenV4 data frames (see `control` module).
/// Pre-v4 versions were removed in 0.4.0 (flag day, #91 amendment).
pub const CONTROL_PROTOCOL_V4: &str = "jumar-control-v4";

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

/// Parse an `edge` config value / route identity (#66):
/// - `host`       → host route, port 443 (default-port form)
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

    // #211
    #[test]
    fn lookup_key_uses_hash_or_plaintext() {
        let mut rule = AuthRule {
            id: None,
            token: "abc".into(),
            token_sha256: None,
            allowed_hostnames: vec![],
            allowed_tcp_ports: vec![],
        };
        assert_eq!(rule.lookup_key(), token_key("abc"));
        // Hash rule: normalized to lowercase, plaintext ignored.
        rule.token_sha256 =
            Some("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into());
        assert_eq!(
            rule.lookup_key(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn principal_id_prefers_explicit_id() {
        let mut rule = AuthRule {
            id: None,
            token: "t".into(),
            token_sha256: None,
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
        // #141/#158: format-control characters are rejected — including
        // the previously omitted ones (U+0600, U+180E, tag characters)
        // and ZWJ/variation selectors (emoji ZWJ labels are rejected;
        // labels are operator-chosen identifiers, see CHANGELOG 0.4.0).
        assert!(!is_valid_client_label("bad\u{0600}label"));
        assert!(!is_valid_client_label("bad\u{180E}label"));
        assert!(!is_valid_client_label("bad\u{E0001}label"));
        assert!(!is_valid_client_label("bad\u{E0020}label"));
        assert!(!is_valid_client_label("family\u{200D}emoji"));
        assert!(!is_valid_client_label("emoji\u{FE0F}selector"));
        // Ordinary international text remains valid.
        assert!(is_valid_client_label("Grüße-München"));
        assert!(is_valid_client_label("client-🔒"));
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
}
