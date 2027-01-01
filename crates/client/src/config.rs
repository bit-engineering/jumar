//! Client configuration and validation. These types belong to the
//! client crate — the server never uses them.

use serde::{Deserialize, Serialize};

use jumar_common::config::{validate_semaphore_permits, ConfigError};
use jumar_common::logging::LogConfig;
use jumar_common::{
    format_edge, is_valid_client_label, is_valid_hostname, parse_port_strict, RouteKey,
    MAX_CLIENT_LABEL_LEN,
};

/// Client-side configuration, RAW serde surface (`jumar client`).
///
/// This struct mirrors the TOML file exactly — flat keys, including
/// the `ca_cert` / `ca_cert_only` pair, which allows invalid
/// combinations. It is converted into the typed [`ClientConfig`] at
/// load ([`RawClientConfig::into_validated`]), so the invalid states
/// never reach runtime — mirroring the server's RawAuthRule →
/// AuthCredential conversion.
///
/// Debug is hand-written: the derived impl would print the plaintext
/// token — a latent leak if anyone ever logs `{config:?}`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawClientConfig {
    /// The server's address, e.g. "jumar.example.com" (port defaults to
    /// 443) or "jumar.example.com:8443". IPv6 literals use brackets:
    /// "[::1]:443". The host part is used for DNS, TCP, TLS SNI
    /// and the Host header of the control handshake.
    pub server_addr: String,
    /// This client's ownership label (sent in the v4 Hello message). Chosen
    /// by the client; part of the (principal, client_id) owner key.
    pub client_id: String,
    /// Bearer token authenticating against the server's [[auth]] rules.
    pub token: String,
    /// Optional extra root CA PEM to trust the server's certificate
    /// (needed for private/test CAs; public CAs use the built-in roots).
    pub ca_cert: Option<String>,
    /// Trust ONLY the configured `ca_cert` CA, dropping the built-in
    /// public roots. Requires `ca_cert`. Meaningful for private
    /// CAs (incl. the demo quickstart); no effect on public-CA
    /// deployments, whose CA is already a public root. This restricts
    /// trust to the CA — it does not pin the server key, so cert
    /// renewal keeps working.
    #[serde(default)]
    pub ca_cert_only: bool,
    /// Timeout for connecting to a local backend. Must be > 0.
    #[serde(default = "default_backend_connect_timeout_secs")]
    pub backend_connect_timeout_secs: u64,
    /// Liveness timeout of the v4 control channel: ping interval
    /// is timeout/3; no Pong within the timeout declares the server
    /// dead. Must be > 0. NOT negotiated with the server — the operator
    /// aligns it with the server's limits.liveness_timeout_secs.
    #[serde(default = "default_liveness_timeout_secs")]
    pub liveness_timeout_secs: u64,
    /// Idle timeout of the backend pipe: no bytes in either
    /// direction for this many seconds tears the stream down, so a
    /// malicious server cannot park request tasks/backend sockets
    /// indefinitely. Mirrors the server's limits.stream_idle_timeout_secs
    ///. Default 300 s; 0 opts out explicitly (long-lived streams:
    /// WebSockets, downloads, SSE).
    #[serde(default = "default_stream_idle_timeout_secs")]
    pub stream_idle_timeout_secs: u64,
    /// Base knob V (client side): the number of concurrent visitors
    /// this client expects across its routes. Derives
    /// the inbound data-plane caps (see the derived getters below) —
    /// the same knob name as the server's limits, each side derives
    /// from its own value. Default 64 (derives 256 streams / 512 per
    /// second, ≈ the pre-0.5 defaults of 256 / 500).
    #[serde(default = "default_expected_visitors_per_client")]
    pub expected_visitors_per_client: usize,
    /// Logging format and level. Optional — human/info by default.
    #[serde(default)]
    pub log: LogConfig,
    /// Routes this client serves: one unified list. Each route's
    /// `edge` value is the route key — `host`, `host:port` or `:port`.
    pub routes: Vec<RouteConfig>,
}

impl std::fmt::Debug for RawClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawClientConfig")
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
    // The shared default also used by machine::Config::default() and
    // the server's limits.liveness_timeout_secs default.
    jumar_common::timing::DEFAULT_LIVENESS_TIMEOUT.as_secs()
}

fn default_stream_idle_timeout_secs() -> u64 {
    // The shared default also used by the server's
    // limits.stream_idle_timeout_secs default.
    jumar_common::timing::DEFAULT_STREAM_IDLE_TIMEOUT.as_secs()
}

/// Default base knob V (client side) — 64, deriving
/// 256 inbound streams / 512 per second (≈ the pre-0.5 defaults).
fn default_expected_visitors_per_client() -> usize {
    64
}

/// Trust mode for the server certificate — the interpreted form of
/// the raw `ca_cert` / `ca_cert_only` TOML pair. Exactly one variant
/// applies by construction; the pair is converted into this at load,
/// so the invalid combination (only without a CA) is unrepresentable
/// at runtime.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CaTrust {
    /// Built-in public roots only (no `ca_cert` configured).
    System,
    /// Built-in public roots PLUS the configured CA.
    Additional(String),
    /// ONLY the configured CA — built-in public roots dropped.
    Only(String),
}

impl CaTrust {
    /// The configured CA path, if any.
    pub fn path(&self) -> Option<&str> {
        match self {
            CaTrust::System => None,
            CaTrust::Additional(p) | CaTrust::Only(p) => Some(p),
        }
    }

    /// Trust only the configured CA (built-in roots dropped).
    pub fn only_configured(&self) -> bool {
        matches!(self, CaTrust::Only(_))
    }
}

/// Client-side configuration, TYPED runtime form. Same fields as
/// [`RawClientConfig`] except the CA pair, which is the [`CaTrust`]
/// enum — produced only by [`RawClientConfig::into_validated`].
///
/// Debug is hand-written: the derived impl would print the plaintext
/// token — a latent leak if anyone ever logs `{config:?}`.
#[derive(Clone)]
pub struct ClientConfig {
    pub server_addr: String,
    pub client_id: String,
    pub token: String,
    pub ca_trust: CaTrust,
    pub backend_connect_timeout_secs: u64,
    pub liveness_timeout_secs: u64,
    pub stream_idle_timeout_secs: u64,
    pub expected_visitors_per_client: usize,
    pub log: LogConfig,
    pub routes: Vec<RouteConfig>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_addr", &self.server_addr)
            .field("client_id", &self.client_id)
            .field("token", &"<redacted>")
            .field("ca_trust", &self.ca_trust)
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

impl RawClientConfig {
    /// Validate, then convert into the typed runtime config. The raw
    /// `ca_cert` / `ca_cert_only` pair becomes the [`CaTrust`] enum
    /// here, so the invalid combination never reaches runtime. The
    /// complete destructuring — no `..` — keeps the raw and typed
    /// field lists in sync at compile time: adding a field to either
    /// struct breaks the build.
    pub fn into_validated(self) -> Result<ClientConfig, ConfigError> {
        validate_client_config(&self)?;
        let RawClientConfig {
            server_addr,
            client_id,
            token,
            ca_cert,
            ca_cert_only,
            backend_connect_timeout_secs,
            liveness_timeout_secs,
            stream_idle_timeout_secs,
            expected_visitors_per_client,
            log,
            routes,
        } = self;
        let ca_trust = match (ca_cert, ca_cert_only) {
            (None, false) => CaTrust::System,
            (Some(path), false) => CaTrust::Additional(path),
            (Some(path), true) => CaTrust::Only(path),
            // validation rejects this above; fail closed anyway
            // (defense in depth, mirroring the old connect-time check)
            (None, true) => {
                return Err(ConfigError::Validation(
                    "ca_cert_only requires ca_cert".to_string(),
                ))
            }
        };
        Ok(ClientConfig {
            server_addr,
            client_id,
            token,
            ca_trust,
            backend_connect_timeout_secs,
            liveness_timeout_secs,
            stream_idle_timeout_secs,
            expected_visitors_per_client,
            log,
            routes,
        })
    }
}

impl ClientConfig {
    pub fn backend_connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.backend_connect_timeout_secs)
    }

    pub fn liveness_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.liveness_timeout_secs)
    }

    /// The sans-I/O machine configuration, derived in one place
    /// (mirroring the server's LimitsConfig::machine_config) so the
    /// connection setup cannot drift from the driver's reads.
    pub fn machine_config(&self) -> jumar_common::control::machine::Config {
        jumar_common::control::machine::Config {
            liveness_timeout: self.liveness_timeout(),
            ..jumar_common::control::machine::Config::default()
        }
    }

    pub fn stream_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.stream_idle_timeout_secs)
    }

    /// Derived cap on concurrently live inbound (visitor) streams per
    /// control connection: 4×V. Bounds what a
    /// malicious server can pin (buffers, tasks, backend sockets); the
    /// effective end-to-end limit is min(server-derived pool, this).
    pub fn max_inbound_streams(&self) -> usize {
        derived_max_inbound_streams(self.expected_visitors_per_client)
    }

    /// Derived sustained rate limit for inbound (data-plane) stream
    /// opens: 8×V per second; the burst
    /// allowance equals max_inbound_streams(). Bounds what a MALICIOUS
    /// SERVER can churn (tasks, backend dials, logs) — the concurrency
    /// cap alone does not bound the RATE. Sized so honest visitor
    /// churn cannot starve legitimate visitors while still bounding a
    /// compromised server's churn.
    pub fn max_inbound_streams_per_sec(&self) -> u64 {
        derived_max_inbound_streams_per_sec(self.expected_visitors_per_client)
    }
}

/// Derived cap on concurrently live inbound streams: 4×V. Free
/// function so validation (on the raw config) and the runtime getter
/// (on the typed config) share one definition.
fn derived_max_inbound_streams(expected_visitors_per_client: usize) -> usize {
    expected_visitors_per_client.saturating_mul(4)
}

/// Derived sustained rate limit for inbound stream opens: 8×V per
/// second. See [`derived_max_inbound_streams`].
fn derived_max_inbound_streams_per_sec(expected_visitors_per_client: usize) -> u64 {
    u64::try_from(expected_visitors_per_client)
        .unwrap_or(u64::MAX)
        .saturating_mul(8)
}
/// Parse a numeric port string; must be 1-65535. `addr` is the full
/// address, used for the error message.
fn parse_port(addr: &str, port: &str) -> Result<u16, ConfigError> {
    // shared strict port rule from the common model; the fixed
    // reasons map to this file's existing messages.
    parse_port_strict(port).map_err(|reason| match reason {
        "numeric" => ConfigError::parse(format!("invalid address {addr:?}: port must be numeric")),
        _ => ConfigError::parse(format!("invalid address {addr:?}: port must be 1-65535")),
    })
}

/// Split a `host[:port]` server address; the port defaults to 443.
/// Strict: a malformed port is an error, never a silent fallback — a
/// typo'd port must fail at startup, not connect to the wrong port or
/// loop on DNS errors forever.
///
/// IPv6 literals use the bracket form: `[::1]:443` → `("::1", 443)`,
/// `[::1]` → `("::1", 443)`. A bare IPv6 address is rejected with a clear
/// message — its colons make host/port splitting ambiguous.
pub fn parse_server_addr(addr: &str) -> Result<(String, u16), ConfigError> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(ConfigError::parse(format!(
                "invalid server_addr {addr:?}: missing ']'"
            )));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(ConfigError::parse(format!(
                "invalid server_addr {addr:?}: empty host"
            )));
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(addr, p)?
        } else {
            return Err(ConfigError::parse(format!(
                "invalid server_addr {addr:?}: expected ':port' after ']'"
            )));
        };
        return Ok((host.to_string(), port));
    }
    if addr.matches(':').count() > 1 {
        return Err(ConfigError::parse(format!(
            "invalid server_addr {addr:?}: IPv6 addresses must be bracketed, e.g. [::1]:443"
        )));
    }
    match addr.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(ConfigError::parse(format!(
                    "invalid server_addr {addr:?}: empty host"
                )));
            }
            Ok((host.to_string(), parse_port(addr, port)?))
        }
        None => {
            if addr.is_empty() {
                return Err(ConfigError::parse(
                    "invalid server_addr: empty address".to_string(),
                ));
            }
            Ok((addr.to_string(), 443))
        }
    }
}
/// One route: an edge address mapped to a local backend.
///
/// Client-side only — never sent over the wire in this form. The route
/// identity is the [`RouteKey`] in `edge`; the backend address stays in
/// the client's config. The same `[[routes]]` list covers host routes
/// (`edge = "toolb.example.com:443"`) and port-only passthrough routes
/// (`edge = ":25"`).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Edge-side address of this route: `host`, `host:port` or `:port`
    /// (port-only). Same grammar as the v4 RouteSnapshot identity; the port
    /// defaults to 443. Parsed into a [`RouteKey`] at deserialization —
    /// malformed values fail the config load.
    pub edge: RouteKey,
    /// Local backend, e.g. "127.0.0.1:3000".
    pub backend: String,
    /// PROXY protocol header prepended to the backend connection:
    /// off | v1 | v2 | v2-ssl. The legacy bool keeps working:
    /// `proxy_protocol = true` means v1. Default off — backends that don't
    /// expect a PROXY line would reject it with 400.
    #[serde(default)]
    pub proxy_protocol: ProxyMode,
}

/// Per-route PROXY protocol emission mode. Client→backend interface
/// only — not part of the server↔client wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyMode {
    #[default]
    Off,
    V1,
    V2,
    /// v2 with the PP2_CLIENT_SSL TLV: "visitor→edge was TLS, edge→backend
    /// is plaintext". The flag is set only when the stream frame says the
    /// edge terminated the visitor's TLS — over passthrough listeners
    /// it stays off because the backend terminates TLS itself.
    V2Ssl,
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
fn validate_backend(backend: &str) -> Result<(), ConfigError> {
    match backend.rsplit_once(':') {
        Some((host, port)) => {
            // The same strict bracket rule dial time uses: malformed
            // bracketed addresses fail here at startup, not at
            // resolution.
            let host = crate::dial::strip_brackets(host).ok_or_else(|| {
                ConfigError::Validation(format!(
                    "invalid backend {backend:?}: malformed brackets (brackets only around a complete IPv6 literal)"
                ))
            })?;
            if host.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "invalid backend {backend:?}: empty host"
                )));
            }
            parse_port(backend, port)?;
            Ok(())
        }
        None => Err(ConfigError::Validation(format!(
            "invalid backend {backend:?}: expected host:port"
        ))),
    }
}

pub fn validate_client_config(config: &RawClientConfig) -> Result<(), ConfigError> {
    validate_identity(config)?;
    validate_tls(config)?;
    validate_routes(config)?;
    validate_limits(config)?;
    Ok(())
}

/// Address, client label and auth token.
fn validate_identity(config: &RawClientConfig) -> Result<(), ConfigError> {
    // Strict address parsing: a typo'd port fails here, not after
    // reconnecting forever.
    parse_server_addr(&config.server_addr)?;
    if !is_valid_client_label(&config.client_id) {
        return Err(ConfigError::Validation(format!(
            "invalid client_id {:?}: must be 1-{} bytes and free of control characters",
            config.client_id, MAX_CLIENT_LABEL_LEN
        )));
    }
    // the token is interpolated raw into the Authorization header —
    // control characters would be header injection (self-harm via one's
    // own config, but fail fast). The 32-char minimum is enforced
    // server-side too; the client should fail at startup with a clear
    // message instead of looping on a confusing 401.
    if config.token.is_empty() || config.token.chars().any(|c| c.is_control()) {
        return Err(ConfigError::Validation(
            "auth token must be non-empty and free of control characters".to_string(),
        ));
    }
    if config.token.len() < 32 {
        return Err(ConfigError::Validation(format!(
            "auth token too short ({} bytes, minimum 32 bytes)",
            config.token.len()
        )));
    }
    Ok(())
}

/// CA certificate settings.
fn validate_tls(config: &RawClientConfig) -> Result<(), ConfigError> {
    // ca_cert_only without ca_cert would trust nothing at all —
    // every dial would fail. Fail fast at startup instead.
    if config.ca_cert_only && config.ca_cert.is_none() {
        return Err(ConfigError::Validation(
            "ca_cert_only requires ca_cert".to_string(),
        ));
    }
    Ok(())
}

/// Routes: at least one entry, valid hostnames, unique normalized keys,
/// parseable backends. (Server-side listener and grant checks happen at
/// registration.)
fn validate_routes(config: &RawClientConfig) -> Result<(), ConfigError> {
    if config.routes.is_empty() {
        return Err(ConfigError::Validation(
            "at least one [[routes]] entry is required".to_string(),
        ));
    }
    let mut keys = std::collections::HashSet::new();
    for r in &config.routes {
        if let Some(host) = &r.edge.hostname {
            if !is_valid_hostname(host) {
                return Err(ConfigError::Validation(format!(
                    "invalid route hostname {host:?}"
                )));
            }
        }
        // compare NORMALIZED keys — case/trailing-dot variants of the
        // same host must not pass as distinct routes (lookups, conflicts and
        // backend resolution all use the normalized canonical form).
        if !keys.insert(r.edge.normalized()) {
            return Err(ConfigError::Validation(format!(
                "duplicate route edge {:?}",
                format_edge(&r.edge)
            )));
        }
        validate_backend(&r.backend)?;
    }
    Ok(())
}

/// Durations and derived caps.
fn validate_limits(config: &RawClientConfig) -> Result<(), ConfigError> {
    // the shared duration bound check (common::config::
    // check_secs). stream_idle_timeout_secs may be 0 (explicit
    // opt-out), so only the upper bound applies to it.
    jumar_common::config::check_secs(
        "backend_connect_timeout_secs",
        config.backend_connect_timeout_secs,
        false,
    )?;
    jumar_common::config::check_secs("liveness_timeout_secs", config.liveness_timeout_secs, false)?;
    jumar_common::config::check_secs(
        "stream_idle_timeout_secs",
        config.stream_idle_timeout_secs,
        true,
    )?;
    // the base knob must be positive (0 would derive
    // a zero inbound cap and drop every visitor stream silently), and
    // the DERIVED cap must fit Tokio's semaphore permit bound.
    if config.expected_visitors_per_client == 0 {
        return Err(ConfigError::Validation(
            "expected_visitors_per_client must be > 0".to_string(),
        ));
    }
    validate_semaphore_permits(
        "expected_visitors_per_client (derived max_inbound_streams = 4×)",
        derived_max_inbound_streams(config.expected_visitors_per_client),
    )?;
    // the same derived cap also feeds a u32 token-bucket burst in
    // the client connection (connection.rs) — above u32::MAX it was
    // silently clamped there with unwrap_or(u32::MAX), contradicting the
    // documented "burst allowance equals max_inbound_streams()". Validate
    // the consumer bound explicitly (mirroring). NOTE: the data-plane
    // window ceiling checked below binds long before this u32 bound, so
    // this check is defense in depth behind the ceiling.
    if derived_max_inbound_streams(config.expected_visitors_per_client) > u32::MAX as usize {
        return Err(ConfigError::Validation(format!(
            "expected_visitors_per_client must be <= {} (derived max_inbound_streams = 4×V must fit its u32 consumer)",
            u32::MAX as usize / 4
        )));
    }
    // the yamux data-plane budget must be representable and within the
    // operational ceiling (mirroring the server-side check; runs on
    // reload too since reload goes through into_validated). The
    // headroom equals one more app cap so the application semaphore
    // rejection always fires before the transport's
    // connection-terminating cap.
    let app_cap = derived_max_inbound_streams(config.expected_visitors_per_client);
    jumar_common::timing::data_plane_stream_budget(
        app_cap,
        app_cap,
        yamux::DEFAULT_CREDIT as usize,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jumar_common::config::MAX_CONFIG_DURATION_SECS;

    fn valid() -> RawClientConfig {
        RawClientConfig {
            server_addr: "jumar.example.com".to_string(),
            client_id: "stack-a".to_string(),
            token: "0123456789abcdef0123456789abcdef".to_string(),
            ca_cert: None,
            ca_cert_only: false,
            backend_connect_timeout_secs: 10,
            liveness_timeout_secs: 15,
            stream_idle_timeout_secs: 300,
            expected_visitors_per_client: 64,
            log: LogConfig::default(),
            routes: vec![RouteConfig {
                edge: jumar_common::parse_edge("app.example.com").unwrap(),
                backend: "127.0.0.1:3000".to_string(),
                proxy_protocol: ProxyMode::Off,
            }],
        }
    }

    #[test]
    fn valid_config_passes() {
        assert!(validate_client_config(&valid()).is_ok());
        // Explicit port and bracketed IPv6 backend are fine too.
        let mut c = valid();
        c.server_addr = "jumar.example.com:8443".to_string();
        c.routes[0].backend = "[::1]:3000".to_string();
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn extreme_visitor_knob_is_rejected_by_the_data_plane_budget() {
        // V=4096 passes the u32 consumer bound (4×V = 16384) but the
        // derived yamux budget ((2×4V+1) streams × 256 KiB ≈ 8.6 GiB)
        // exceeds the operational ceiling — validation must reject it
        // at startup/reload instead of unbounding the window later.
        let mut c = valid();
        c.expected_visitors_per_client = 4096;
        let err = validate_client_config(&c).expect_err("extreme V must be rejected");
        assert!(
            err.to_string().contains("data-plane"),
            "unexpected error message: {err}"
        );
        // a large but representable deployment still passes.
        let mut c = valid();
        c.expected_visitors_per_client = 512;
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn rejects_zero_expected_visitors() {
        // The V knob must be positive (0 would derive a zero inbound
        // cap and drop every visitor stream silently). The semaphore
        // helper itself is tested in jumar_common::config.
        let mut c = valid();
        c.expected_visitors_per_client = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("expected_visitors_per_client must be > 0"));
    }

    #[test]
    fn derived_cap_fits_its_consumers() {
        // the derived 4×V cap feeds a u32 token-bucket burst and the
        // yamux data-plane budget. The operational window ceiling binds
        // long before the u32 consumer bound (V ≈ 2^30 would derive a
        // multi-petabyte window), so extreme V is rejected at validation
        // with the knob named in the message; the u32 consumer check
        // remains as defense in depth behind the ceiling.
        let mut c = valid();
        c.expected_visitors_per_client = u32::MAX as usize / 4;
        let error = validate_client_config(&c).unwrap_err();
        // callers can match the failure CLASS, not the string.
        assert!(matches!(error, ConfigError::Validation(_)));
        let error = error.to_string();
        assert!(error.contains("expected_visitors_per_client"), "{error}");
        // a large but representable deployment still passes.
        let mut c = valid();
        c.expected_visitors_per_client = 512;
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn rejects_bad_server_addr() {
        for bad in [
            "jumar.example.com:99999",
            "jumar.example.com:44m",
            "jumar.example.com:0",
            "jumar.example.com:",
            ":443",
            "",
        ] {
            let mut c = valid();
            c.server_addr = bad.to_string();
            assert!(
                validate_client_config(&c).is_err(),
                "server_addr {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_client_id_and_token() {
        let mut c = valid();
        c.client_id = String::new();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("client_id"));

        let mut c = valid();
        c.token = String::new();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("token"));
    }

    #[test]
    fn rejects_token_with_control_characters() {
        // the token is interpolated raw into the Authorization
        // header — CRLF would be header injection.
        let mut c = valid();
        c.token = "0123456789abcdef0123456789ab\r\nX-Evil: 1".to_string();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("control characters"));
    }

    #[test]
    fn rejects_short_token() {
        // the 32-char minimum is enforced server-side; the client
        // fails fast at startup instead of looping on a 401.
        let mut c = valid();
        c.token = "short".to_string();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("too short"));
    }

    #[test]
    fn rejects_ca_cert_only_without_ca_cert() {
        // ca_cert_only without ca_cert would trust nothing at all.
        let mut c = valid();
        c.ca_cert_only = true;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("ca_cert_only requires ca_cert"));
        // With a CA set it validates.
        c.ca_cert = Some("certs/ca.pem".to_string());
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn ca_pair_converts_into_the_ca_trust_enum() {
        // the raw pair's four combinations map to exactly three enum
        // variants; the fourth (only without a CA) is rejected.
        let mut c = valid();
        assert!(matches!(
            c.clone().into_validated().unwrap().ca_trust,
            CaTrust::System
        ));
        c.ca_cert = Some("certs/ca.pem".to_string());
        assert!(matches!(
            c.clone().into_validated().unwrap().ca_trust,
            CaTrust::Additional(p) if p == "certs/ca.pem"
        ));
        c.ca_cert_only = true;
        assert!(matches!(
            c.clone().into_validated().unwrap().ca_trust,
            CaTrust::Only(p) if p == "certs/ca.pem"
        ));
        c.ca_cert = None;
        let err = c.into_validated().unwrap_err().to_string();
        assert!(err.contains("ca_cert_only requires ca_cert"), "{err}");
    }

    #[test]
    fn rejects_zero_liveness_timeout() {
        // the client liveness knob must be > 0.
        let mut c = valid();
        c.liveness_timeout_secs = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("liveness_timeout_secs"));
    }

    #[test]
    fn rejects_overflowing_durations() {
        // a duration typo (u64::MAX) would panic Instant
        // arithmetic in connection tasks — validation must reject it.
        for (name, set) in [
            (
                "backend_connect_timeout_secs",
                (|c: &mut RawClientConfig| c.backend_connect_timeout_secs = u64::MAX)
                    as fn(&mut RawClientConfig),
            ),
            ("liveness_timeout_secs", |c: &mut RawClientConfig| {
                c.liveness_timeout_secs = u64::MAX
            }),
            ("stream_idle_timeout_secs", |c: &mut RawClientConfig| {
                c.stream_idle_timeout_secs = u64::MAX
            }),
        ] {
            let mut c = valid();
            set(&mut c);
            let err = validate_client_config(&c).unwrap_err().to_string();
            assert!(
                err.contains(name) && err.contains("31 days"),
                "unexpected error for {name}: {err}"
            );
        }
        // The boundary value is accepted; stream_idle_timeout_secs = 0
        // remains a valid explicit opt-out.
        let mut c = valid();
        c.backend_connect_timeout_secs = MAX_CONFIG_DURATION_SECS;
        c.liveness_timeout_secs = MAX_CONFIG_DURATION_SECS;
        c.stream_idle_timeout_secs = MAX_CONFIG_DURATION_SECS;
        assert!(validate_client_config(&c).is_ok());
        let mut c = valid();
        c.stream_idle_timeout_secs = 0;
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn debug_output_redacts_the_token() {
        // a derived Debug would print the plaintext token.
        let c = valid();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(&c.token), "Debug leaked the token: {dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn rejects_empty_routes() {
        let mut c = valid();
        c.routes.clear();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("routes"));
    }

    #[test]
    fn rejects_zero_backend_connect_timeout() {
        let mut c = valid();
        c.backend_connect_timeout_secs = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("backend_connect_timeout_secs"));
    }

    #[test]
    fn backend_connect_timeout_defaults_to_10s() {
        // TOML without the knob must deserialize with the default.
        let toml = r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
"#;
        let c: RawClientConfig = toml::from_str(toml).unwrap();
        assert_eq!(c.backend_connect_timeout_secs, 10);
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn log_config_parses_and_defaults() {
        // [log] section optional; human/info defaults; bad values rejected.
        let base = r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
"#;
        let c: RawClientConfig = toml::from_str(base).unwrap();
        assert_eq!(c.log.format, jumar_common::logging::LogFormat::Human);
        assert_eq!(c.log.level, jumar_common::logging::LogLevel::Info);

        let json = format!("{base}\n[log]\nformat = \"json\"\nlevel = \"debug\"\n");
        let c: RawClientConfig = toml::from_str(&json).unwrap();
        assert_eq!(c.log.format, jumar_common::logging::LogFormat::Json);
        assert_eq!(c.log.level, jumar_common::logging::LogLevel::Debug);

        let bad = format!("{base}\n[log]\nformat = \"xml\"\n");
        assert!(toml::from_str::<RawClientConfig>(&bad).is_err());
    }

    #[test]
    fn proxy_mode_parses_legacy_bool_and_strings() {
        // backward compatible — existing `proxy_protocol = true`
        // configs keep meaning v1.
        fn mode(toml_field: &str) -> Result<ProxyMode, String> {
            let toml = format!(
                r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
{toml_field}
"#
            );
            toml::from_str::<RawClientConfig>(&toml)
                .map(|c| c.routes[0].proxy_protocol)
                .map_err(|e| e.to_string())
        }
        assert_eq!(mode("proxy_protocol = true").unwrap(), ProxyMode::V1);
        assert_eq!(mode("proxy_protocol = false").unwrap(), ProxyMode::Off);
        assert_eq!(mode("proxy_protocol = \"off\"").unwrap(), ProxyMode::Off);
        assert_eq!(mode("proxy_protocol = \"v1\"").unwrap(), ProxyMode::V1);
        assert_eq!(mode("proxy_protocol = \"v2\"").unwrap(), ProxyMode::V2);
        assert_eq!(
            mode("proxy_protocol = \"v2-ssl\"").unwrap(),
            ProxyMode::V2Ssl
        );
        // Absent field defaults to off.
        assert_eq!(mode("").unwrap(), ProxyMode::Off);
        assert!(mode("proxy_protocol = \"bogus\"").is_err());
    }

    #[test]
    fn rejects_invalid_route_hostname() {
        let mut c = valid();
        // Syntactically parseable, but not a valid hostname — validation
        // catches it, not the grammar parser.
        c.routes[0].edge = jumar_common::parse_edge("bad host!").unwrap();
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("hostname"));
    }

    #[test]
    fn rejects_bad_backends() {
        for bad in [
            "127.0.0.1",          // no port
            "127.0.0.1:",         // empty port
            "127.0.0.1:3000O",    // non-numeric port
            "127.0.0.1:0",        // port zero
            "127.0.0.1:99999",    // out of range
            ":3000",              // empty host
            "[::1:3000",          // unmatched bracket
            "[::1]junk:3000",     // trailing junk after the bracket
            "[example.com]:3000", // brackets around a hostname
            "ho[st]:3000",        // stray bracket
        ] {
            let mut c = valid();
            c.routes[0].backend = bad.to_string();
            assert!(
                validate_client_config(&c).is_err(),
                "backend {bad:?} must be rejected"
            );
        }
        // a complete bracketed IPv6 literal stays valid
        let mut c = valid();
        c.routes[0].backend = "[::1]:3000".to_string();
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn accepts_port_only_routes() {
        // a client may serve only port-only (passthrough) routes.
        let mut c = valid();
        c.routes.clear();
        c.routes.push(RouteConfig {
            edge: jumar_common::parse_edge(":25").unwrap(),
            backend: "127.0.0.1:2525".to_string(),
            proxy_protocol: ProxyMode::V2,
        });
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn rejects_duplicate_route_keys() {
        // Same key written two ways: bare host and explicit :443.
        let mut c = valid();
        c.routes.push(RouteConfig {
            edge: jumar_common::parse_edge("app.example.com:443").unwrap(),
            backend: "127.0.0.1:3001".to_string(),
            proxy_protocol: ProxyMode::Off,
        });
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("duplicate route edge"));
        // Duplicate port-only key.
        let mut c = valid();
        for backend in ["127.0.0.1:25", "127.0.0.1:26"] {
            c.routes.push(RouteConfig {
                edge: jumar_common::parse_edge(":25").unwrap(),
                backend: backend.to_string(),
                proxy_protocol: ProxyMode::Off,
            });
        }
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("duplicate route edge"));
        // semantically identical keys (case / trailing-dot variants)
        // must also be rejected — they normalize to the same RouteKey.
        let mut c = valid();
        c.routes.push(RouteConfig {
            edge: jumar_common::parse_edge("APP.example.com.").unwrap(),
            backend: "127.0.0.1:3002".to_string(),
            proxy_protocol: ProxyMode::Off,
        });
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("duplicate route edge"));
    }

    #[test]
    fn malformed_edge_fails_at_deserialize() {
        // grammar errors fail the config load with a clear message.
        for bad in ["host:", ":", ":abc", "host:0"] {
            let toml = format!(
                r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "{bad}"
backend = "127.0.0.1:3000"
"#
            );
            assert!(
                toml::from_str::<RawClientConfig>(&toml).is_err(),
                "edge {bad:?} must fail deserialization"
            );
        }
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
        // bracketed IPv6 literals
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
        let err = parse_server_addr("::1").unwrap_err();
        // a parse-class failure, matchable without string matching.
        assert!(matches!(err, ConfigError::Parse { .. }));
        assert!(err.to_string().contains("bracketed"));
        assert!(parse_server_addr("::1:443")
            .unwrap_err()
            .to_string()
            .contains("bracketed"));
        assert!(parse_server_addr("[::1")
            .unwrap_err()
            .to_string()
            .contains("missing ']'"));
        assert!(parse_server_addr("[]:443")
            .unwrap_err()
            .to_string()
            .contains("empty host"));
        assert!(parse_server_addr("[::1]x")
            .unwrap_err()
            .to_string()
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
