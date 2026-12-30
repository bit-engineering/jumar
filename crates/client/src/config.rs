//! Client configuration and validation (#240): moved from jumar_common
//! (lib.rs / config.rs) to the owning crate — the server never uses
//! these types.

use serde::{Deserialize, Serialize};

use jumar_common::config::{validate_semaphore_permits, ConfigError, MAX_CONFIG_DURATION_SECS};
use jumar_common::logging::LogConfig;
use jumar_common::{
    format_edge, is_valid_client_label, is_valid_hostname, parse_port_strict, RouteKey,
    MAX_CLIENT_LABEL_LEN,
};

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
    pub log: LogConfig,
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
/// Parse a numeric port string; must be 1-65535. `addr` is the full
/// address, used for the error message.
fn parse_port(addr: &str, port: &str) -> Result<u16, ConfigError> {
    // #270: shared strict port rule from the common model; the fixed
    // reasons map to this file's existing messages.
    parse_port_strict(port).map_err(|reason| match reason {
        "numeric" => ConfigError::Parse(format!("invalid address {addr:?}: port must be numeric")),
        _ => ConfigError::Parse(format!("invalid address {addr:?}: port must be 1-65535")),
    })
}

/// Split a `host[:port]` server address; the port defaults to 443.
/// Strict: a malformed port is an error, never a silent fallback — a
/// typo'd port must fail at startup, not connect to the wrong port or
/// loop on DNS errors forever.
///
/// IPv6 literals use the bracket form (#80): `[::1]:443` → `("::1", 443)`,
/// `[::1]` → `("::1", 443)`. A bare IPv6 address is rejected with a clear
/// message — its colons make host/port splitting ambiguous.
pub fn parse_server_addr(addr: &str) -> Result<(String, u16), ConfigError> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(ConfigError::Parse(format!(
                "invalid server_addr {addr:?}: missing ']'"
            )));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(ConfigError::Parse(format!(
                "invalid server_addr {addr:?}: empty host"
            )));
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(addr, p)?
        } else {
            return Err(ConfigError::Parse(format!(
                "invalid server_addr {addr:?}: expected ':port' after ']'"
            )));
        };
        return Ok((host.to_string(), port));
    }
    if addr.matches(':').count() > 1 {
        return Err(ConfigError::Parse(format!(
            "invalid server_addr {addr:?}: IPv6 addresses must be bracketed, e.g. [::1]:443"
        )));
    }
    match addr.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "invalid server_addr {addr:?}: empty host"
                )));
            }
            Ok((host.to_string(), parse_port(addr, port)?))
        }
        None => {
            if addr.is_empty() {
                return Err(ConfigError::Parse(
                    "invalid server_addr: empty address".to_string(),
                ));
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
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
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

pub fn validate_client_config(config: &ClientConfig) -> Result<(), ConfigError> {
    // Strict address parsing: a typo'd port fails here, not after
    // reconnecting forever.
    parse_server_addr(&config.server_addr)?;
    if !is_valid_client_label(&config.client_id) {
        return Err(ConfigError::Validation(format!(
            "invalid client_id {:?}: must be 1-{} bytes and free of control characters",
            config.client_id, MAX_CLIENT_LABEL_LEN
        )));
    }
    // #77: the token is interpolated raw into the Authorization header —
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
    // #212: ca_cert_only without ca_cert would trust nothing at all —
    // every dial would fail. Fail fast at startup instead.
    if config.ca_cert_only && config.ca_cert.is_none() {
        return Err(ConfigError::Validation(
            "ca_cert_only requires ca_cert (#212)".to_string(),
        ));
    }
    if config.routes.is_empty() {
        return Err(ConfigError::Validation(
            "at least one [[routes]] entry is required".to_string(),
        ));
    }
    if config.backend_connect_timeout_secs == 0 {
        return Err(ConfigError::Validation(
            "backend_connect_timeout_secs must be > 0".to_string(),
        ));
    }
    // #114: the client's liveness timeout is configurable now.
    if config.liveness_timeout_secs == 0 {
        return Err(ConfigError::Validation(
            "liveness_timeout_secs must be > 0".to_string(),
        ));
    }
    // #208: upper bounds on every config-derived duration — an
    // overflowing value would panic Instant arithmetic in connection
    // tasks (see MAX_CONFIG_DURATION_SECS). stream_idle_timeout_secs
    // may be 0 (explicit opt-out), so only the upper bound applies.
    for (name, v) in [
        (
            "backend_connect_timeout_secs",
            config.backend_connect_timeout_secs,
        ),
        ("liveness_timeout_secs", config.liveness_timeout_secs),
        ("stream_idle_timeout_secs", config.stream_idle_timeout_secs),
    ] {
        if v > MAX_CONFIG_DURATION_SECS {
            return Err(ConfigError::Validation(format!(
                "{name} must be <= {MAX_CONFIG_DURATION_SECS} (31 days)"
            )));
        }
    }
    // #137/#176 step 4: the base knob must be positive (0 would derive
    // a zero inbound cap and drop every visitor stream silently), and
    // the DERIVED cap must fit Tokio's semaphore permit bound.
    if config.expected_visitors_per_client == 0 {
        return Err(ConfigError::Validation(
            "expected_visitors_per_client must be > 0".to_string(),
        ));
    }
    validate_semaphore_permits(
        "expected_visitors_per_client (derived max_inbound_streams = 4×)",
        config.max_inbound_streams(),
    )?;
    // #226: the same derived cap also feeds a u32 token-bucket burst in
    // the client connection (connection.rs) — above u32::MAX it was
    // silently clamped there with unwrap_or(u32::MAX), contradicting the
    // documented "burst allowance equals max_inbound_streams()". Validate
    // the consumer bound explicitly (mirroring #184).
    if config.max_inbound_streams() > u32::MAX as usize {
        return Err(ConfigError::Validation(format!(
            "expected_visitors_per_client must be <= {} (derived max_inbound_streams = 4×V must fit its u32 consumer)",
            u32::MAX as usize / 4
        )));
    }
    // #66: unified routes — hostname (if present) must be valid, route
    // keys must be unique, backends must parse. (Server-side listener and
    // grant checks happen at registration.)
    let mut keys = std::collections::HashSet::new();
    for r in &config.routes {
        if let Some(host) = &r.edge.hostname {
            if !is_valid_hostname(host) {
                return Err(ConfigError::Validation(format!(
                    "invalid route hostname {host:?}"
                )));
            }
        }
        // #142: compare NORMALIZED keys — case/trailing-dot variants of the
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> ClientConfig {
        ClientConfig {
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
    fn derived_cap_fits_its_u32_consumer() {
        // #226: the derived 4×V cap becomes a u32 token-bucket burst in
        // the client connection; above u32::MAX it was silently clamped.
        let mut c = valid();
        c.expected_visitors_per_client = u32::MAX as usize / 4;
        assert!(validate_client_config(&c).is_ok());
        c.expected_visitors_per_client = u32::MAX as usize / 4 + 1;
        let error = validate_client_config(&c).unwrap_err();
        // #249: callers can match the failure CLASS, not the string.
        assert!(matches!(error, ConfigError::Validation(_)));
        let error = error.to_string();
        assert!(error.contains("expected_visitors_per_client"), "{error}");
        assert!(error.contains("u32"), "{error}");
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
        // #77: the token is interpolated raw into the Authorization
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
        // #77: the 32-char minimum is enforced server-side; the client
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
        // #212: ca_cert_only without ca_cert would trust nothing at all.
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
    fn rejects_zero_liveness_timeout() {
        // #114: the client liveness knob must be > 0.
        let mut c = valid();
        c.liveness_timeout_secs = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .to_string()
            .contains("liveness_timeout_secs"));
    }

    #[test]
    fn rejects_overflowing_durations() {
        // #208: a duration typo (u64::MAX) would panic Instant
        // arithmetic in connection tasks — validation must reject it.
        for (name, set) in [
            (
                "backend_connect_timeout_secs",
                (|c: &mut ClientConfig| c.backend_connect_timeout_secs = u64::MAX)
                    as fn(&mut ClientConfig),
            ),
            ("liveness_timeout_secs", |c: &mut ClientConfig| {
                c.liveness_timeout_secs = u64::MAX
            }),
            ("stream_idle_timeout_secs", |c: &mut ClientConfig| {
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
        // #77: a derived Debug would print the plaintext token.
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
        // #22: TOML without the knob must deserialize with the default.
        let toml = r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
"#;
        let c: ClientConfig = toml::from_str(toml).unwrap();
        assert_eq!(c.backend_connect_timeout_secs, 10);
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn log_config_parses_and_defaults() {
        // #4: [log] section optional; human/info defaults; bad values rejected.
        let base = r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
"#;
        let c: ClientConfig = toml::from_str(base).unwrap();
        assert_eq!(c.log.format, jumar_common::logging::LogFormat::Human);
        assert_eq!(c.log.level, jumar_common::logging::LogLevel::Info);

        let json = format!("{base}\n[log]\nformat = \"json\"\nlevel = \"debug\"\n");
        let c: ClientConfig = toml::from_str(&json).unwrap();
        assert_eq!(c.log.format, jumar_common::logging::LogFormat::Json);
        assert_eq!(c.log.level, jumar_common::logging::LogLevel::Debug);

        let bad = format!("{base}\n[log]\nformat = \"xml\"\n");
        assert!(toml::from_str::<ClientConfig>(&bad).is_err());
    }

    #[test]
    fn proxy_mode_parses_legacy_bool_and_strings() {
        // #52: backward compatible — existing `proxy_protocol = true`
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
            toml::from_str::<ClientConfig>(&toml)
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
            "127.0.0.1",       // no port
            "127.0.0.1:",      // empty port
            "127.0.0.1:3000O", // non-numeric port
            "127.0.0.1:0",     // port zero
            "127.0.0.1:99999", // out of range
            ":3000",           // empty host
        ] {
            let mut c = valid();
            c.routes[0].backend = bad.to_string();
            assert!(
                validate_client_config(&c).is_err(),
                "backend {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_port_only_routes() {
        // #66: a client may serve only port-only (passthrough) routes.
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
        // #142: semantically identical keys (case / trailing-dot variants)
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
        // #66: grammar errors fail the config load with a clear message.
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
                toml::from_str::<ClientConfig>(&toml).is_err(),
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
        let err = parse_server_addr("::1").unwrap_err();
        // #249: a parse-class failure, matchable without string matching.
        assert!(matches!(err, ConfigError::Parse(_)));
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
