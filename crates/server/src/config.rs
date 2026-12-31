//! Server config validation (pure function, unit-tested in this file).

use serde::Deserialize;
use std::collections::HashMap;

use jumar_common::config::ConfigError;
use jumar_common::{
    host_matches, is_valid_hostname, normalize_hostname, validate_pattern, RouteKey,
};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Server-side configuration (`jumar server`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Listener table: one entry per port, each with a fixed mode.
    /// The control channel is served on the sni-mode listener named by
    /// `control`. Replaces the old `https_addr` — breaking config change
    /// in 0.3.0.
    pub listeners: Vec<ListenerConfig>,
    /// Control channel address: `host` or `host:port` in the same
    /// grammar as a route `edge` value (port default 443). The hostname is
    /// reserved — it dispatches to the control channel on its sni-mode
    /// listener (dispatch is by SNI) and must be covered by one of
    /// the certificate zones.
    pub control: RouteKey,
    /// Certificates the edge terminates TLS with. Each entry covers one
    /// wildcard zone and is selected by SNI name. Since an SNI name
    /// matching no zone is refused at the handshake (strict) — there
    /// is no default-certificate fallback. Raw on the wire; validation
    /// converts each entry into the typed [`CertificateConfig`].
    pub certificates: Vec<RawCertificateConfig>,
    /// Authentication rules: token → allowed hostnames. No per-client
    /// entries — new stacks join with just a token.
    pub auth: Vec<RawAuthRule>,
    /// Edge hardening limits (abuse resistance). All optional — defaults
    /// suit a typical single-host setup and can be overridden per deployment.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Logging format and level. Optional — human/info by default.
    #[serde(default)]
    pub log: jumar_common::logging::LogConfig,
}

/// One edge listener: a port plus its fixed routing mode.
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
    /// Admission policy: whether this listener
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

/// Listener routing mode. Fixed per port in the server config —
/// a client requesting a mismatched mode gets a clear conflict error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerMode {
    /// TLS terminated at the edge, routed by the TLS SNI name under the
    /// (port, hostname) key. The only host-routed mode; hosts the
    /// control channel on its configured port. Since the edge never
    /// parses visitor HTTP — SNI is the only routing input, and unmatched
    /// SNI names are refused at the handshake (strict).
    Sni,
    /// Raw TCP piped end-to-end, routed by the port-only route key
    /// (`(port, None)`).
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

/// Edge admission policy: whether a listener
/// may dispatch visitor routes. The pre-dispatch budget is the same on
/// both policies (per-IP conn guard + handshake-phase guards) — the
/// policy decides what dispatch may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionPolicy {
    /// Shared listener (default): visitor routes are dispatched — the
    /// data permit is acquired at dispatch, post-SNI, and held for the
    /// visitor connection's lifetime. Control connections
    /// never touch the data cap, so a visitor flood holding every data
    /// slot cannot block client reconnects. Pre-auth control
    /// handshakes hold handshake-phase slots until the post-auth swap.
    #[default]
    DataCapped,
    /// Dedicated control listener: visitor dispatch is refused (config
    /// and snapshot validation already prevent visitor routes here,
    ///). Pre-auth handshakes hold only handshake-phase slots — a
    /// per-IP cap (limits-derived, 2× expected_clients) plus a global
    /// backstop (limits-derived, 256× expected_clients) — and the real control
    /// permit is acquired only after auth, at the post-auth swap
    /// unauthenticated peers can never spend authenticated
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

/// Edge hardening limits. Three base
/// knobs — expected_clients (C), expected_visitors_per_client (V),
/// expected_routes_per_client (R) — derive every concurrency cap;
/// only protocol-semantic times, abuse rates and the auth throttle
/// stay explicit. Fewer knobs means fewer operator-misconfiguration
/// opportunities. Request-level rate limiting is intentionally NOT
/// here: the edge pipes raw bytes and routes per connection, so it
/// never sees individual requests — that is the stack's reverse
/// proxy job.
/// Auth-failure throttling is a FIXED protocol constant, not a knob —
/// bad-token failures per source IP before the response changes from
/// 401 to 429.
pub const AUTH_FAIL_THRESHOLD: u32 = 5;
/// Window for auth-failure counting, in seconds.
pub const AUTH_FAIL_WINDOW_SECS: u64 = 60;

/// Transport headroom above the per-client data-stream app cap for the
/// yamux stream cap: covers streams released app-side but not yet
/// removed from yamux's count (dropped handles are removed on the
/// connection's next poll), so the application's rejection always fires
/// before the transport's connection-terminating cap.
pub(crate) const SERVER_STREAM_HEADROOM: usize = 2;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// ONE total deadline for the whole pre-auth phase — TLS handshake,
    /// upgrade-header read, control-stream open and the Hello wait all
    /// share this one absolute budget, started at accept — merged from
    /// the former header_timeout_secs + tls_handshake_timeout_secs.
    /// One total deadline, not per-phase, so a slowloris drip cannot
    /// get 2× the time by splitting across phases. Also used as the
    /// per-write backpressure deadline of handshake responses. Must be > 0.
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
    /// Idle timeout for piped streams: no traffic in either direction for
    /// this many seconds tears the pipe down (default changed to 300
    /// in). 0 disables it explicitly — long-lived streams (WebSockets,
    /// downloads, SSE) are legitimate, so operators serving them can opt
    /// out. The default bounds how long a silent connection can hold a
    /// per-client stream permit. Protocol-semantic, stays explicit.
    pub stream_idle_timeout_secs: u64,
    /// Liveness timeout of the v4 control channel (PROTOCOL.md §4.4): the ping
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
            handshake_timeout_secs: jumar_common::timing::DEFAULT_HANDSHAKE_TIMEOUT.as_secs(),
            expected_clients: 32,
            expected_visitors_per_client: 64,
            expected_routes_per_client: 16,
            control_rate_per_min: 30,
            conn_rate_per_sec: 20,
            stream_idle_timeout_secs: jumar_common::timing::DEFAULT_STREAM_IDLE_TIMEOUT.as_secs(),
            liveness_timeout_secs: jumar_common::timing::DEFAULT_LIVENESS_TIMEOUT.as_secs(),
        }
    }
}

/// Derived caps. All saturating — config validation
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
    /// max concurrent streams per source IP WITHIN one client
    /// connection: max(4, V/8), capped at pool−1 — one source can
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
    /// Global cap on live control connections across all principals:
    /// 8×C — a handshake beyond the cap is refused with 429.
    pub fn max_control_connections(&self) -> usize {
        self.expected_clients.saturating_mul(8)
    }
    /// Per-principal cap on live control connections: 2×C — counts
    /// pre-Hello connections too, so one token cannot park the global
    /// slots with connections that never send a Hello.
    pub fn max_control_connections_per_principal(&self) -> usize {
        self.expected_clients.saturating_mul(2)
    }
    /// Global cap on concurrently live VISITOR connections: 16×C×V
    /// (16× the expected concurrent visitor load). Acquired at visitor
    /// dispatch (post-SNI), never by control connections.
    pub fn max_data_connections(&self) -> usize {
        self.expected_clients
            .saturating_mul(self.expected_visitors_per_client)
            .saturating_mul(16)
    }
    /// Global backstop on PRE-DISPATCH handshakes across all listeners:
    /// 256×C = 128× the per-IP handshake cap. With the hierarchical
    /// limiter multipliers [1,4,16] that fill ratio takes 128 distinct
    /// /64s, 32 /56s or 8 /48s — many distinct /48s must not fill the
    /// backstop alone. Acquired at accept, released at the dispatch
    /// swap (visitor) or post-auth swap (control).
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
    pub fn stream_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.stream_idle_timeout_secs)
    }
    pub fn liveness_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.liveness_timeout_secs)
    }

    /// The server machine's config, derived from the limits — one
    /// derivation point for every construction site (drive loop,
    /// arbiter, fixtures).
    pub fn machine_config(&self) -> jumar_common::control::machine::Config {
        jumar_common::control::machine::Config {
            liveness_timeout: self.liveness_timeout(),
            max_snapshot_routes: u32::try_from(self.max_routes_per_snapshot())
                .expect("derived max_routes_per_snapshot is validated to fit u32"),
            ..jumar_common::control::machine::Config::default()
        }
    }
}

/// One authentication rule as deserialized from TOML: the raw
/// `token` / `token_sha256` pair. Validation converts each rule into
/// the typed [`AuthRule`] (credential enum), so the both-set and
/// neither-set states never reach runtime.
///
/// Debug is hand-written: the derived impl would print the plaintext
/// token — a latent leak if anyone ever logs `{config:?}`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAuthRule {
    /// Stable principal identity. Optional; defaults to the rule's
    /// position in the [[auth]] array. Do not reorder rules across a
    /// config reload — positions are principal identities then.
    pub id: Option<String>,
    /// Plaintext token. Exactly one of `token` / `token_sha256`
    /// must be set; an absent or empty `token` means "use the
    /// hash". The server only ever needs the SHA-256 at runtime.
    #[serde(default)]
    pub token: String,
    /// SHA-256 hex of the token — configure this instead of
    /// `token` to keep the plaintext out of the server config. Print
    /// with `openssl dgst -sha256`. 64 hex characters, case-insensitive
    /// (normalized to lowercase for lookup). Client configs still hold
    /// the plaintext (the client needs the secret for the Bearer
    /// credential) — this hardening is server-side only.
    #[serde(default)]
    pub token_sha256: Option<String>,
    pub allowed_hostnames: Vec<String>,
    /// Raw-TCP ports this principal may register. Strict allowlist:
    /// only configured passthrough listener ports can be granted.
    #[serde(default)]
    pub allowed_tcp_ports: Vec<u16>,
}

impl std::fmt::Debug for RawAuthRule {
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

/// The interpreted auth credential: exactly one of plaintext or
/// SHA-256 hash, by construction. The raw TOML pair is converted into
/// this at validation, so the both-set and neither-set states never
/// reach runtime.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthCredential {
    /// Plaintext token — hashed for the lookup key.
    Plaintext(String),
    /// Pre-computed SHA-256 hex, normalized to lowercase at validation.
    Sha256(String),
}

impl AuthCredential {
    /// The principal lookup key: the configured hash or the SHA-256 of
    /// the plaintext (the server never needs the plaintext at runtime).
    pub fn lookup_key(&self) -> String {
        match self {
            AuthCredential::Plaintext(t) => token_key(t),
            AuthCredential::Sha256(h) => h.clone(),
        }
    }
}

impl std::fmt::Debug for AuthCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never print the secret, whichever form it takes
        f.write_str("<redacted>")
    }
}

/// One validated authentication rule: the credential is an enum, so
/// the both-set and neither-set states are unrepresentable at runtime.
#[derive(Clone)]
pub struct AuthRule {
    pub id: Option<String>,
    pub credential: AuthCredential,
    pub allowed_hostnames: Vec<String>,
    pub allowed_tcp_ports: Vec<u16>,
}

impl AuthRule {
    pub fn lookup_key(&self) -> String {
        self.credential.lookup_key()
    }
}

impl std::fmt::Debug for AuthRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRule")
            .field("id", &self.id)
            .field("credential", &self.credential)
            .field("allowed_hostnames", &self.allowed_hostnames)
            .field("allowed_tcp_ports", &self.allowed_tcp_ports)
            .finish()
    }
}

/// One certificate as configured: a wildcard zone plus its PEM files.
/// Certificates are renewed by an external ACME client (acme.sh, lego,
/// certbot, ...) and picked up automatically by the file watcher;
/// native ACME was removed in 0.3. The `cert_file`/`key_file` pair is
/// optional here so a half-configured pair parses; validation rejects
/// it and converts the entry into the typed [`CertificateConfig`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCertificateConfig {
    /// Wildcard zone this certificate covers, e.g. "*.example.com".
    /// Also used to select the certificate for an incoming SNI name.
    pub zone: String,
    /// PEM certificate chain file.
    pub cert_file: Option<String>,
    /// PEM private key file.
    pub key_file: Option<String>,
}

/// One certificate's PEM file pair — both paths present by
/// construction; a half-configured pair never reaches runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemFiles {
    pub cert_file: String,
    pub key_file: String,
}

/// One validated certificate: a wildcard zone plus its PEM file pair.
#[derive(Debug, Clone)]
pub struct CertificateConfig {
    pub zone: String,
    pub pem: PemFiles,
}

/// Lookup key for the token → principal table: hex SHA-256 of the
/// token. Raw tokens never appear in map keys or debug output.
pub fn token_key(token: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The principal id of an auth rule: the explicit `id` if set,
/// otherwise the rule's position in the [[auth]] array as a string.
pub fn principal_id(id: &Option<String>, index: usize) -> String {
    id.clone().unwrap_or_else(|| index.to_string())
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

/// Validate the whole config and convert the raw auth rules into the
/// typed form. The returned rules are what runtime uses — the raw
/// token pair never reaches it.
/// The typed form validation produces: raw serde structures converted
/// into the runtime types (auth credential enum, certificate PEM
/// pair), so invalid combinations never reach runtime.
#[derive(Debug)]
pub struct ValidatedConfig {
    pub auth: Vec<AuthRule>,
    pub certificates: Vec<CertificateConfig>,
}

pub fn validate_config(config: &ServerConfig) -> Result<ValidatedConfig, ConfigError> {
    let listener_modes = validate_listeners(config)?;
    let certificates = validate_certificates(config)?;
    validate_control(config, &listener_modes)?;
    let auth = validate_auth(config, &listener_modes)?;
    validate_limits(config)?;
    Ok(ValidatedConfig { auth, certificates })
}

/// Listeners: one entry per port, at least one sni-mode listener (the
/// control channel lives on it). Returns the port → mode map the
/// control and auth sections check against.
fn validate_listeners(config: &ServerConfig) -> Result<HashMap<u16, ListenerMode>, ConfigError> {
    // listener table — one entry per port, at least one sni-mode
    // listener (the control channel lives on it).
    if config.listeners.is_empty() {
        return Err(ConfigError::Validation(
            "at least one [[listeners]] entry is required".into(),
        ));
    }
    let mut listener_modes: HashMap<u16, ListenerMode> = HashMap::new();
    for l in &config.listeners {
        if l.port == 0 {
            return Err(ConfigError::Validation(
                "listener port must be between 1 and 65535".into(),
            ));
        }
        if l.address.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "listener port {} has an empty bind address",
                l.port
            )));
        }
        if let Some(existing) = listener_modes.insert(l.port, l.mode) {
            return Err(ConfigError::Validation(format!(
                "duplicate listener port {} (modes {} and {})",
                l.port,
                existing.as_str(),
                l.mode.as_str()
            )));
        }
        // a control_only listener never dispatches visitor
        // routes, which only passthrough/sni data paths serve — and
        // passthrough never dispatches to the control route at all.
        if l.admission == AdmissionPolicy::ControlOnly && l.mode != ListenerMode::Sni {
            return Err(ConfigError::Validation(format!(
                "listener port {} has admission = \"control_only\" but mode is {} (control_only requires an sni-mode listener)",
                l.port,
                l.mode.as_str()
            )));
        }
    }
    if !config.listeners.iter().any(|l| l.mode == ListenerMode::Sni) {
        return Err(ConfigError::Validation(
            "at least one sni-mode listener is required (the control channel lives on it)".into(),
        ));
    }
    Ok(listener_modes)
}

/// Certificates: at least one zone, no duplicates, no overlaps (SNI
/// picks the first match, so a shadowed certificate is unreachable).
fn validate_certificates(config: &ServerConfig) -> Result<Vec<CertificateConfig>, ConfigError> {
    if config.certificates.is_empty() {
        return Err(ConfigError::Validation(
            "at least one [[certificates]] entry is required".into(),
        ));
    }
    let mut zones = std::collections::HashSet::new();
    for c in &config.certificates {
        validate_pattern(&c.zone)?;
        // Reject duplicate zones (SNI picks the first match, so
        // duplicates would silently shadow).
        if !zones.insert(normalize_hostname(&c.zone)) {
            return Err(ConfigError::Validation(format!(
                "duplicate certificate zone {:?}",
                c.zone
            )));
        }
    }
    // distinct zones can still overlap — an exact host covered by
    // a configured wildcard zone. (Under single-level wildcard semantics
    // two distinct wildcards never overlap: a host matching `*.a.b` has
    // two labels before `b`, which `*.b` does not match.) SNI picks the
    // first matching slot, so the shadowed certificate is unreachable.
    // Settled decision: reject overlapping pairs at validation, for now;
    // defining precedence would be a follow-up if ever needed.
    let normalized: Vec<String> = config
        .certificates
        .iter()
        .map(|c| normalize_hostname(&c.zone))
        .collect();
    for (i, a) in normalized.iter().enumerate() {
        for b in &normalized[i + 1..] {
            if host_matches(a, b) || host_matches(b, a) {
                return Err(ConfigError::Validation(format!(
                    "certificate zones {a:?} and {b:?} overlap — SNI picks the first match, so one certificate would silently shadow the other"
                )));
            }
        }
    }
    // Convert raw → typed: a half-configured pair is rejected here
    // (it previously surfaced later, from the TLS build).
    config
        .certificates
        .iter()
        .map(|c| {
            let (Some(cert_file), Some(key_file)) = (&c.cert_file, &c.key_file) else {
                return Err(ConfigError::Validation(format!(
                    "certificate {}: set both cert_file and key_file (PEM pair)",
                    c.zone
                )));
            };
            Ok(CertificateConfig {
                zone: c.zone.clone(),
                pem: PemFiles {
                    cert_file: cert_file.clone(),
                    key_file: key_file.clone(),
                },
            })
        })
        .collect()
}

/// Control channel: hostname mandatory, its port must be an sni-mode
/// listener, and some certificate zone must cover the hostname.
fn validate_control(
    config: &ServerConfig,
    listener_modes: &HashMap<u16, ListenerMode>,
) -> Result<(), ConfigError> {
    // the control channel address is a route key — hostname
    // mandatory, port default 443 — and its port must be an sni-mode
    // listener (the only TLS-terminating mode).
    let Some(control_host) = config.control.hostname.as_deref() else {
        return Err(ConfigError::Validation(
            "control requires a hostname, e.g. \"jumar.example.com:443\"".into(),
        ));
    };
    let control = normalize_hostname(control_host);
    if !is_valid_hostname(&control) {
        return Err(ConfigError::Validation(format!(
            "invalid control hostname {control_host:?}"
        )));
    }
    match listener_modes.get(&config.control.port) {
        None => {
            return Err(ConfigError::Validation(format!(
                "control port {} has no configured listener",
                config.control.port
            )));
        }
        Some(m) if *m != ListenerMode::Sni => {
            return Err(ConfigError::Validation(format!(
                "control port {} is {} mode; the control channel requires an sni-mode listener",
                config.control.port,
                m.as_str()
            )));
        }
        _ => {}
    }
    if !config
        .certificates
        .iter()
        .any(|c| host_matches(&c.zone, &control))
    {
        return Err(ConfigError::Validation(format!(
            "control hostname {control:?} is not covered by any certificate zone"
        )));
    }
    Ok(())
}

/// Auth rules: unique principal ids, exactly one of token/token_sha256,
/// no duplicate tokens, grants valid against the listener table.
fn validate_auth(
    config: &ServerConfig,
    listener_modes: &HashMap<u16, ListenerMode>,
) -> Result<Vec<AuthRule>, ConfigError> {
    // principal ids must be unique across rules — the explicit `id`
    // or, when absent, the rule's array position. Two rules sharing a
    // principal would silently share route ownership.
    let mut principal_ids = std::collections::HashSet::new();
    let mut tokens: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut rules = Vec::with_capacity(config.auth.len());
    for (i, rule) in config.auth.iter().enumerate() {
        let pid = principal_id(&rule.id, i);
        if !principal_ids.insert(pid.clone()) {
            return Err(ConfigError::Validation(format!(
                "duplicate principal id {pid:?} (explicit id or array position)"
            )));
        }
        if let Some(id) = &rule.id {
            if id.is_empty() || id.chars().any(|c| c.is_control()) {
                return Err(ConfigError::Validation(format!(
                    "auth rule with invalid id {id:?}"
                )));
            }
        }
        // exactly one of `token` / `token_sha256` must be set; the raw
        // pair converts into the credential enum here, so the invalid
        // combinations never reach runtime.
        let credential = match (&rule.token_sha256, rule.token.is_empty()) {
            (Some(_), false) => {
                return Err(ConfigError::Validation(format!(
                    "auth rule {pid:?} sets both token and token_sha256: set exactly one"
                )))
            }
            (None, true) => {
                return Err(ConfigError::Validation(format!(
                    "auth rule {pid:?} with empty token: set token or token_sha256"
                )))
            }
            (Some(h), true) => {
                if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(ConfigError::Validation(format!(
                        "auth rule {pid:?} token_sha256 must be 64 hex characters (print with `openssl dgst -sha256`)"
                    )));
                }
                AuthCredential::Sha256(h.to_ascii_lowercase())
            }
            (None, false) => {
                // candidate tokens are trimmed before hashing while rule
                // tokens are hashed raw — a whitespace-padded rule token would
                // resolve as its trimmed twin (credential confusion between two
                // rules). Reject at validation, fail fast. The token itself is
                // never echoed in the error (tokens never logged).
                if rule.token.trim() != rule.token {
                    return Err(ConfigError::Validation(format!(
                        "auth rule {pid:?} token has leading/trailing whitespace"
                    )));
                }
                // short tokens are brute-forceable within the rate limits.
                // the minimum is 32 BYTES (UTF-8), not characters — the
                // message must say bytes (THREAT-MODEL aligned in the docs pass).
                if rule.token.len() < 32 {
                    return Err(ConfigError::Validation(format!(
                        "auth rule token too short ({} bytes, minimum 32 bytes)",
                        rule.token.len()
                    )));
                }
                AuthCredential::Plaintext(rule.token.clone())
            }
        };
        if rule.allowed_hostnames.is_empty() && rule.allowed_tcp_ports.is_empty() {
            return Err(ConfigError::Validation(
                "auth rule with no grants (allowed_hostnames and allowed_tcp_ports are both empty)"
                    .into(),
            ));
        }
        for p in &rule.allowed_hostnames {
            validate_pattern(p)?;
        }
        // TCP port grants are a strict allowlist — the port must be a
        // configured passthrough listener.
        for p in &rule.allowed_tcp_ports {
            if *p == 0 {
                return Err(ConfigError::Validation(format!(
                    "auth rule grants invalid tcp port {p}"
                )));
            }
            match listener_modes.get(p) {
                None => {
                    return Err(ConfigError::Validation(format!(
                        "auth rule grants tcp port {p} but no listener is configured for it"
                    )));
                }
                Some(m) if *m != ListenerMode::Passthrough => {
                    return Err(ConfigError::Validation(format!(
                        "auth rule grants tcp port {p} but its listener mode is {} (only passthrough ports accept TCP routes)",
                        m.as_str()
                    )));
                }
                _ => {}
            }
        }
        // a token may appear in exactly ONE [[auth]] rule. Two rules
        // sharing a token would have different principal ids, and the
        // principals map insert would silently make the last rule win —
        // the token's identity becomes ambiguous. Fail fast instead.
        // (One token shared by several CLIENTS is fine — that is one rule
        // used by many clients, not two rules.) Compared on the lookup KEY,
        // so a plaintext rule and a hash rule of the same token
        // collide too.
        if !tokens.insert(credential.lookup_key()) {
            return Err(ConfigError::Validation(
                "duplicate token in [[auth]] rules".to_string(),
            ));
        }
        rules.push(AuthRule {
            id: rule.id.clone(),
            credential,
            allowed_hostnames: rule.allowed_hostnames.clone(),
            allowed_tcp_ports: rule.allowed_tcp_ports.clone(),
        });
    }
    Ok(rules)
}

/// Limits: positive base knobs, bounded durations (shared
/// common::config::check_secs), derived values within their consumer
/// bounds.
fn validate_limits(config: &ServerConfig) -> Result<(), ConfigError> {
    // Limits of zero would lock the edge down completely — reject them as
    // config errors instead of silently bricking the server.
    let l = &config.limits;
    // the shared duration bound check (common::config::
    // check_secs) — > 0 and <= MAX_CONFIG_DURATION_SECS, except
    // stream_idle_timeout_secs which may be 0 (explicit opt-out for
    // long-lived streams).
    jumar_common::config::check_secs(
        "limits.handshake_timeout_secs",
        l.handshake_timeout_secs,
        false,
    )?;
    jumar_common::config::check_secs(
        "limits.liveness_timeout_secs",
        l.liveness_timeout_secs,
        false,
    )?;
    jumar_common::config::check_secs(
        "limits.stream_idle_timeout_secs",
        l.stream_idle_timeout_secs,
        true,
    )?;
    // the three base knobs must be positive (0 would derive
    // zero caps and lock the edge down completely).
    for (name, v) in [
        ("expected_clients", l.expected_clients),
        (
            "expected_visitors_per_client",
            l.expected_visitors_per_client,
        ),
        ("expected_routes_per_client", l.expected_routes_per_client),
    ] {
        if v == 0 {
            return Err(ConfigError::Validation(format!(
                "limits.{name} must be > 0"
            )));
        }
    }
    // every DERIVED value used to size a Tokio semaphore must fit
    // Tokio's permit bound — validating the derived values bounds the
    // base knobs against overflow at the same time.
    for (name, value) in [
        ("limits.expected_visitors_per_client (derived max_streams_per_client = 4×)", l.max_streams_per_client()),
        ("limits.expected_clients (derived max_control_connections = 8×)", l.max_control_connections()),
        ("limits.expected_clients×expected_visitors_per_client (derived max_data_connections = 16×C×V)", l.max_data_connections()),
        ("limits.expected_clients (derived max_control_handshakes = 256×)", l.max_control_handshakes()),
    ] {
        jumar_common::config::validate_semaphore_permits(name, value)?;
    }
    // the yamux data-plane budget (stream cap + aggregate receive
    // window) must be representable and within the operational ceiling
    // — yamux's setters multiply unchecked, so unrepresentable values
    // would panic or silently unbound the window at connection time
    // instead of failing startup here.
    jumar_common::timing::data_plane_stream_budget(
        l.max_streams_per_client(),
        SERVER_STREAM_HEADROOM,
        yamux::DEFAULT_CREDIT as usize,
    )?;
    // the control machine stores this cap as u32. Reject values that
    // would truncate in the adapter instead of silently changing the hard
    // cap (2^32 would truncate to zero and fall back to the minimum 256).
    if l.max_routes_per_snapshot() > u32::MAX as usize {
        return Err(ConfigError::Validation(format!(
            "limits.expected_routes_per_client (derived max_routes_per_snapshot = 4×) must be <= {}",
            u32::MAX / 4
        )));
    }
    for (name, v) in [
        ("control_rate_per_min", l.control_rate_per_min),
        ("conn_rate_per_sec", l.conn_rate_per_sec),
    ] {
        if v == 0 {
            return Err(ConfigError::Validation(format!(
                "limits.{name} must be > 0"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
control = "jumar.example.com"

[[listeners]]
port = 443
mode = "sni"

[[certificates]]
zone = "*.example.com"
cert_file = "cert.pem"
key_file = "key.pem"

[[auth]]
token = "0123456789abcdef0123456789abcdef"
allowed_hostnames = ["*.example.com"]
"#;

    fn check(toml: &str) -> Result<(), String> {
        // Test-local helper: string assertions below stay unchanged;
        // the production callers match on ConfigError variants directly.
        validate_config(&toml::from_str(toml).unwrap())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn valid_config_passes() {
        assert!(check(VALID).is_ok());
        assert!(check(&format!("{VALID}\n[limits]\nhandshake_timeout_secs = 5\n")).is_ok());
    }

    #[test]
    fn extreme_visitor_knob_is_rejected_by_the_data_plane_budget() {
        // V=2^44 passes the semaphore permit bound (16×C×V = 2^48) but
        // the derived yamux budget (4V+headroom+1 streams × 256 KiB)
        // overflows usize / exceeds the operational ceiling — validation
        // must reject it at startup instead of panicking or silently
        // unbounding the window at connection time.
        let toml = format!(
            "{VALID}\n[limits]\nexpected_visitors_per_client = {}\n",
            1u64 << 44
        );
        let err = check(&toml).expect_err("extreme V must be rejected");
        assert!(
            err.contains("data-plane"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn overflowing_durations_are_rejected() {
        // a duration typo (u64::MAX) would panic Instant
        // arithmetic in connection tasks — validation must reject it.
        for knob in [
            "handshake_timeout_secs",
            "liveness_timeout_secs",
            "stream_idle_timeout_secs",
        ] {
            let err = check(&format!("{VALID}\n[limits]\n{knob} = {}\n", u64::MAX)).unwrap_err();
            assert!(
                err.contains(knob) && err.contains("31 days"),
                "unexpected error for {knob}: {err}"
            );
        }
        // The boundary value itself is accepted.
        assert!(check(&format!(
            "{VALID}\n[limits]\nhandshake_timeout_secs = {}\n",
            jumar_common::config::MAX_CONFIG_DURATION_SECS
        ))
        .is_ok());
        // stream_idle_timeout_secs = 0 remains a valid explicit opt-out.
        assert!(check(&format!(
            "{VALID}\n[limits]\nstream_idle_timeout_secs = 0\n"
        ))
        .is_ok());
    }

    #[test]
    fn requires_at_least_one_certificate() {
        // `certificates` is a required TOML field, so clear it after parsing.
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.certificates.clear();
        assert!(validate_config(&cfg)
            .unwrap_err()
            .to_string()
            .contains("certificates"));
    }

    #[test]
    fn rejects_half_configured_pem_pair() {
        // a half-configured pair parses (both fields are Option in the
        // raw form) but must not reach runtime — validation rejects it.
        let toml = VALID.replace("key_file = \"key.pem\"\n", "");
        let err = check(&toml).unwrap_err();
        assert!(
            err.contains("set both cert_file and key_file"),
            "unexpected error: {err}"
        );
        // same for a missing cert_file
        let toml = VALID.replace("cert_file = \"cert.pem\"\n", "");
        assert!(check(&toml)
            .unwrap_err()
            .contains("set both cert_file and key_file"));
    }

    #[test]
    fn rejects_duplicate_zones() {
        let toml = format!("{VALID}\n[[certificates]]\nzone = \"*.example.com\"\ncert_file = \"a\"\nkey_file = \"b\"\n");
        assert!(check(&toml).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn rejects_overlapping_zones() {
        // an exact host covered by a configured wildcard zone
        // silently shadows the exact certificate (SNI picks first match).
        let toml = format!("{VALID}\n[[certificates]]\nzone = \"a.example.com\"\ncert_file = \"a\"\nkey_file = \"b\"\n");
        assert!(check(&toml).unwrap_err().contains("overlap"));
        // Two labels below the wildcard suffix: NOT covered (single-level
        // wildcard semantics) — accepted.
        let toml = format!("{VALID}\n[[certificates]]\nzone = \"a.b.example.com\"\ncert_file = \"a\"\nkey_file = \"b\"\n");
        assert!(check(&toml).is_ok());
        // Distinct wildcards never overlap under single-level semantics
        // (mirrors the e2e configs) — accepted.
        let toml = format!("{VALID}\n[[certificates]]\nzone = \"*.apps.example.com\"\ncert_file = \"a\"\nkey_file = \"b\"\n");
        assert!(check(&toml).is_ok());
    }

    #[test]
    fn rejects_invalid_zone_pattern() {
        let toml = VALID.replace("zone = \"*.example.com\"", "zone = \"*.*.example.com\"");
        assert!(check(&toml).is_err());
    }

    #[test]
    fn control_hostname_must_be_covered_by_a_zone() {
        let toml = VALID.replace("jumar.example.com", "jumar.other.com");
        assert!(check(&toml).unwrap_err().contains("not covered"));
    }

    #[test]
    fn control_requires_a_hostname() {
        let toml = VALID.replace("control = \"jumar.example.com\"", "control = \":443\"");
        assert!(check(&toml).unwrap_err().contains("requires a hostname"));
    }

    #[test]
    fn control_port_must_be_a_configured_listener() {
        let toml = VALID.replace(
            "control = \"jumar.example.com\"",
            "control = \"jumar.example.com:8443\"",
        );
        assert!(check(&toml).unwrap_err().contains("no configured listener"));
    }

    #[test]
    fn control_port_must_be_sni_mode() {
        // A passthrough port cannot host the control channel.
        let toml = format!("{VALID}\n[[listeners]]\nport = 2525\nmode = \"passthrough\"\n")
            .replace(
                "control = \"jumar.example.com\"",
                "control = \"jumar.example.com:2525\"",
            );
        assert!(check(&toml).unwrap_err().contains("sni-mode"));
    }

    #[test]
    fn control_port_defaults_to_443() {
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.control.port, 443);
        assert_eq!(cfg.control.hostname.as_deref(), Some("jumar.example.com"));
    }

    #[test]
    fn rejects_short_and_empty_tokens() {
        let short = VALID.replace("0123456789abcdef0123456789abcdef", "short");
        assert!(check(&short).unwrap_err().contains("too short"));
        let empty = VALID.replace("0123456789abcdef0123456789abcdef", "");
        assert!(check(&empty).unwrap_err().contains("empty token"));
    }

    #[test]
    fn rejects_whitespace_padded_tokens() {
        // candidate tokens are trimmed before hashing but rule
        // tokens are hashed raw — a padded rule token would resolve as
        // its trimmed twin. Rejected at validation.
        let leading = VALID.replace(
            "0123456789abcdef0123456789abcdef",
            " 0123456789abcdef0123456789abcdef",
        );
        assert!(check(&leading).unwrap_err().contains("whitespace"));
        let trailing = VALID.replace(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef ",
        );
        assert!(check(&trailing).unwrap_err().contains("whitespace"));
        // The error must not echo the token itself.
        let err = check(&trailing).unwrap_err();
        assert!(!err.contains("0123456789abcdef"));
    }

    #[test]
    fn rejects_duplicate_principal_ids() {
        // two rules with the same explicit id would share ownership.
        let dup = format!(
            "{VALID}\n[[auth]]\nid = \"dup\"\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\n[[auth]]\nid = \"dup\"\ntoken = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nallowed_hostnames = [\"b.example.com\"]\n"
        );
        assert!(check(&dup).unwrap_err().contains("duplicate principal id"));
    }

    #[test]
    fn rejects_id_colliding_with_array_position() {
        // VALID's rule sits at position 0 (principal "0"); a second
        // rule with explicit id "0" collides with it.
        let collide = format!(
            "{VALID}\n[[auth]]\nid = \"0\"\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\n"
        );
        assert!(check(&collide)
            .unwrap_err()
            .contains("duplicate principal id"));
    }

    #[test]
    fn rejects_duplicate_tokens() {
        // a token in two rules is ambiguous (different principal ids,
        // last rule would silently win) — fail fast at startup.
        let dup = format!(
            "{VALID}\n[[auth]]\ntoken = \"0123456789abcdef0123456789abcdef\"\nallowed_hostnames = [\"other.example.com\"]\n"
        );
        assert!(check(&dup).unwrap_err().contains("duplicate token"));
        // Same grants do not matter — the token itself is the duplicate.
        let same_grants = format!(
            "{VALID}\n[[auth]]\ntoken = \"0123456789abcdef0123456789abcdef\"\nallowed_hostnames = [\"*.example.com\"]\n"
        );
        assert!(check(&same_grants).unwrap_err().contains("duplicate token"));
    }

    #[test]
    fn accepts_token_sha256_rules() {
        let hash = crate::config::token_key("0123456789abcdef0123456789abcdef");
        let toml = VALID.replace(
            "token = \"0123456789abcdef0123456789abcdef\"",
            &format!("token_sha256 = \"{hash}\""),
        );
        assert!(check(&toml).is_ok(), "hash rule must validate: {toml}");
        // Uppercase hex is accepted (normalized at lookup).
        let upper = toml.replace(&hash, &hash.to_ascii_uppercase());
        assert!(check(&upper).is_ok());
    }

    #[test]
    fn rejects_both_token_and_hash() {
        let hash = crate::config::token_key("0123456789abcdef0123456789abcdef");
        let toml = VALID.replace(
            "allowed_hostnames",
            &format!("token_sha256 = \"{hash}\"\nallowed_hostnames"),
        );
        assert!(check(&toml).unwrap_err().contains("exactly one"));
    }

    #[test]
    fn rejects_malformed_hash() {
        let short = VALID.replace(
            "token = \"0123456789abcdef0123456789abcdef\"",
            "token_sha256 = \"abcd\"",
        );
        assert!(check(&short).unwrap_err().contains("64 hex"));
        let non_hex = VALID.replace(
            "token = \"0123456789abcdef0123456789abcdef\"",
            &format!("token_sha256 = \"{}\"", "z".repeat(64)),
        );
        assert!(check(&non_hex).unwrap_err().contains("64 hex"));
    }

    #[test]
    fn rejects_duplicate_across_plaintext_and_hash() {
        // on the lookup key: a plaintext rule and a hash rule of the
        // same token collide.
        let hash = crate::config::token_key("0123456789abcdef0123456789abcdef");
        let toml = format!(
            "{VALID}\n[[auth]]\ntoken_sha256 = \"{hash}\"\nallowed_hostnames = [\"other.example.com\"]\n"
        );
        assert!(check(&toml).unwrap_err().contains("duplicate token"));
    }

    #[test]
    fn rejects_zero_limits() {
        // the three base knobs are validated (0 would
        // derive zero caps and lock the edge down completely).
        for knob in [
            "expected_clients",
            "expected_visitors_per_client",
            "expected_routes_per_client",
        ] {
            let toml = format!("{VALID}\n[limits]\n{knob} = 0\n");
            assert!(check(&toml).unwrap_err().contains("must be > 0"), "{knob}");
        }
    }

    #[test]
    fn snapshot_route_cap_validates_u32_boundary() {
        // derived max_routes_per_snapshot = 4×R must
        // fit the machine's u32 cap.
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.limits.expected_routes_per_client = 0;
        assert!(validate_config(&cfg)
            .unwrap_err()
            .to_string()
            .contains("expected_routes_per_client must be > 0"));

        cfg.limits.expected_routes_per_client = (u32::MAX / 4) as usize;
        assert!(validate_config(&cfg).is_ok());

        #[cfg(target_pointer_width = "64")]
        {
            cfg.limits.expected_routes_per_client = (u32::MAX / 4 + 1) as usize;
            assert!(validate_config(&cfg)
                .unwrap_err()
                .to_string()
                .contains("expected_routes_per_client"));
        }
    }

    #[test]
    fn semaphore_caps_validate_tokio_upper_bound() {
        // the DERIVED semaphore caps must fit Tokio's
        // permit bound. The derived caps interact (all scale with the
        // base knobs), so the test pins the OTHER knob small and walks
        // the binding cap to its exact boundary: data = 16×C×V binds
        // first for V (V ≤ MAX/16 at C=1), handshakes = 256×C binds
        // first for C (C ≤ MAX/256 at V=1).
        let max = tokio::sync::Semaphore::MAX_PERMITS;
        // V boundary via the data cap (C=1): the data-plane window
        // ceiling binds long before the semaphore bound (V ≈ MAX/16
        // would derive an astronomical window), so extreme V is
        // rejected at validation with the knob named; the semaphore
        // check remains as defense in depth behind the ceiling.
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.limits.expected_clients = 1;
        cfg.limits.expected_visitors_per_client = max / 16;
        let error = validate_config(&cfg).unwrap_err();
        assert!(matches!(error, ConfigError::Validation(_)));
        assert!(
            error.to_string().contains("expected_visitors_per_client"),
            "{error}"
        );
        // a large but representable V still passes.
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.limits.expected_clients = 1;
        cfg.limits.expected_visitors_per_client = 512;
        assert!(validate_config(&cfg).is_ok(), "representable V must pass");
        // C boundary via the handshake backstop (V=1): 256×C == MAX passes.
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.limits.expected_visitors_per_client = 1;
        cfg.limits.expected_clients = max / 256;
        assert!(validate_config(&cfg).is_ok(), "256×C maximum must pass");
        cfg.limits.expected_clients = max / 256 + 1;
        let error = validate_config(&cfg).unwrap_err();
        assert!(matches!(error, ConfigError::Validation(_)));
        let error = error.to_string();
        assert!(error.contains("expected_clients"), "{error}");
        assert!(error.contains("Tokio semaphore maximum"), "{error}");
    }

    #[test]
    fn derived_caps_default_and_scale_with_base_knobs() {
        // defaults C=32, V=64, R=16 and the derivation
        // formulas.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.limits.expected_clients, 32);
        assert_eq!(cfg.limits.expected_visitors_per_client, 64);
        assert_eq!(cfg.limits.expected_routes_per_client, 16);
        assert_eq!(cfg.limits.max_data_connections(), 16 * 32 * 64);
        assert_eq!(cfg.limits.max_control_connections(), 8 * 32);
        assert_eq!(cfg.limits.max_control_connections_per_principal(), 2 * 32);
        assert_eq!(cfg.limits.max_streams_per_client(), 4 * 64);
        assert_eq!(cfg.limits.max_streams_per_ip_per_client(), 8);
        assert_eq!(cfg.limits.max_connections_per_ip(), 2 * 64);
        assert_eq!(cfg.limits.max_control_handshakes(), 256 * 32);
        assert_eq!(cfg.limits.max_handshakes_per_ip(), 2 * 32);
        assert_eq!(cfg.limits.max_routes_per_snapshot(), 4 * 16);

        let cfg: ServerConfig = toml::from_str(&format!(
            "{VALID}\n[limits]\nexpected_clients = 2\nexpected_visitors_per_client = 3\nexpected_routes_per_client = 5\n"
        ))
        .unwrap();
        assert_eq!(cfg.limits.max_data_connections(), 16 * 2 * 3);
        assert_eq!(cfg.limits.max_control_connections_per_principal(), 4);
        assert_eq!(cfg.limits.max_streams_per_client(), 12);
        assert_eq!(cfg.limits.max_streams_per_ip_per_client(), 4); // max(4, 3/8)
        assert_eq!(cfg.limits.max_routes_per_snapshot(), 20);

        // at V=1 the raw max(4, V/8) equalled the whole 4×V pool —
        // the pool−1 cap restores "one source can never fill the pool".
        let cfg: ServerConfig = toml::from_str(&format!(
            "{VALID}\n[limits]\nexpected_visitors_per_client = 1\n"
        ))
        .unwrap();
        assert_eq!(cfg.limits.max_streams_per_client(), 4);
        assert_eq!(cfg.limits.max_streams_per_ip_per_client(), 3);
        let cfg: ServerConfig = toml::from_str(&format!(
            "{VALID}\n[limits]\nexpected_visitors_per_client = 2\n"
        ))
        .unwrap();
        assert_eq!(cfg.limits.max_streams_per_client(), 8);
        assert_eq!(cfg.limits.max_streams_per_ip_per_client(), 4); // unchanged
    }

    #[test]
    fn requires_at_least_one_listener() {
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.listeners.clear();
        assert!(validate_config(&cfg)
            .unwrap_err()
            .to_string()
            .contains("listeners"));
    }

    #[test]
    fn requires_an_sni_mode_listener() {
        // The control channel is served on sni-mode listeners only.
        let toml = VALID.replace("mode = \"sni\"", "mode = \"passthrough\"");
        assert!(check(&toml).unwrap_err().contains("sni-mode"));
    }

    #[test]
    fn rejects_duplicate_listener_ports() {
        let toml = format!("{VALID}\n[[listeners]]\nport = 443\nmode = \"sni\"\n");
        assert!(check(&toml)
            .unwrap_err()
            .contains("duplicate listener port"));
    }

    #[test]
    fn rejects_zero_listener_port() {
        let toml = VALID.replace("port = 443", "port = 0");
        assert!(check(&toml).unwrap_err().contains("between 1 and 65535"));
    }

    #[test]
    fn rejects_rule_with_no_grants() {
        let toml = format!(
            "{VALID}\n[[auth]]\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = []\n"
        );
        assert!(check(&toml).unwrap_err().contains("no grants"));
    }

    #[test]
    fn rejects_tcp_grant_without_listener() {
        let toml = format!(
            "{VALID}\n[[auth]]\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\nallowed_tcp_ports = [25]\n"
        );
        assert!(check(&toml).unwrap_err().contains("no listener"));
    }

    #[test]
    fn rejects_tcp_grant_on_non_passthrough_port() {
        // VALID's listener 443 is sni-mode.
        let toml = format!(
            "{VALID}\n[[auth]]\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\nallowed_tcp_ports = [443]\n"
        );
        assert!(check(&toml).unwrap_err().contains("passthrough"));
    }

    #[test]
    fn accepts_tcp_grant_on_passthrough_listener() {
        let toml = format!(
            "{VALID}\n[[listeners]]\nport = 25\nmode = \"passthrough\"\n[[auth]]\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\nallowed_tcp_ports = [25]\n"
        );
        assert!(check(&toml).is_ok());
    }

    #[test]
    fn admission_defaults_to_data_capped_and_parses() {
        // absent → data_capped; explicit values parse.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.listeners[0].admission, AdmissionPolicy::DataCapped);
        let toml = VALID.replace(
            "mode = \"sni\"",
            "mode = \"sni\"\nadmission = \"control_only\"",
        );
        let cfg: ServerConfig = toml::from_str(&toml).unwrap();
        assert_eq!(cfg.listeners[0].admission, AdmissionPolicy::ControlOnly);
        assert!(check(&toml).is_ok());
    }

    #[test]
    fn rejects_control_only_on_passthrough_listener() {
        // passthrough never dispatches to the control route.
        let toml = format!(
            "{VALID}\n[[listeners]]\nport = 25\nmode = \"passthrough\"\nadmission = \"control_only\"\n"
        );
        assert!(check(&toml)
            .unwrap_err()
            .contains("control_only requires an sni-mode listener"));
    }

    #[test]
    fn handshake_caps_are_derived() {
        // the handshake-phase caps are derived from
        // expected_clients (per-IP 2×C, global backstop 256×C) — no
        // per-listener knob anymore.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.limits.max_handshakes_per_ip(), 2 * 32);
        assert_eq!(cfg.limits.max_control_handshakes(), 256 * 32);

        let cfg: ServerConfig =
            toml::from_str(&format!("{VALID}\n[limits]\nexpected_clients = 4\n")).unwrap();
        assert_eq!(cfg.limits.max_handshakes_per_ip(), 8);
        assert_eq!(cfg.limits.max_control_handshakes(), 1024);
        assert!(validate_config(&cfg).is_ok());
    }
}

#[cfg(test)]
mod model_tests {
    use super::*;

    #[test]
    fn token_key_is_hex_sha256() {
        // SHA-256("abc") — well-known test vector.
        assert_eq!(
            token_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn lookup_key_uses_hash_or_plaintext() {
        let plaintext = AuthCredential::Plaintext("abc".into());
        assert_eq!(plaintext.lookup_key(), token_key("abc"));
        // Hash rule: normalized to lowercase at validation.
        let hashed = AuthCredential::Sha256(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        );
        assert_eq!(
            hashed.lookup_key(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn principal_id_prefers_explicit_id() {
        let mut id = None;
        assert_eq!(principal_id(&id, 3), "3");
        id = Some("mail-stack".into());
        assert_eq!(principal_id(&id, 3), "mail-stack");
    }

    #[test]
    fn auth_rule_debug_redacts_secrets() {
        // the plaintext token and the configured hash must
        // never appear in Debug output (moved from the client config
        // tests).
        let rule = AuthRule {
            id: None,
            credential: AuthCredential::Plaintext("0123456789abcdef0123456789abcdef".to_string()),
            allowed_hostnames: vec!["*.example.com".to_string()],
            allowed_tcp_ports: vec![],
        };
        let dbg = format!("{rule:?}");
        assert!(
            !dbg.contains("0123456789abcdef0123456789abcdef"),
            "Debug leaked the token: {dbg}"
        );
        assert!(dbg.contains("<redacted>"), "{dbg}");

        let hashed = AuthRule {
            id: None,
            credential: AuthCredential::Sha256("ab".repeat(32)),
            allowed_hostnames: vec![],
            allowed_tcp_ports: vec![],
        };
        let dbg = format!("{hashed:?}");
        assert!(
            !dbg.contains(&"ab".repeat(32)),
            "Debug leaked the hash: {dbg}"
        );
    }
}
