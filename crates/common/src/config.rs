//! Client config validation (pure function, unit-tested in this file).
//! Mirrors the server's validate_config: config errors fail fast at
//! startup with a clear message instead of looping forever at runtime.

use crate::{
    is_valid_client_label, is_valid_hostname, parse_port, parse_server_addr, ClientConfig,
};

/// #185: validate a value used as `tokio::sync::Semaphore::new` permits.
/// Tokio panics above MAX_PERMITS; centralize the bound so startup and
/// reload reject the named knob instead of crashing or crash-looping.
pub fn validate_semaphore_permits(name: &str, value: usize) -> Result<(), String> {
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    if value > max {
        return Err(format!("{name} must be <= {max} (Tokio semaphore maximum)"));
    }
    Ok(())
}

/// Validate a backend `host:port` address (bracketed IPv6 hosts allowed).
fn validate_backend(backend: &str) -> Result<(), String> {
    match backend.rsplit_once(':') {
        Some((host, port)) => {
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            if host.is_empty() {
                return Err(format!("invalid backend {backend:?}: empty host"));
            }
            parse_port(backend, port)?;
            Ok(())
        }
        None => Err(format!("invalid backend {backend:?}: expected host:port")),
    }
}

/// #208: upper bound for every config-derived duration (seconds).
///
/// `Instant::now() + duration` (and tokio's timers, which add the
/// duration to the current instant internally) PANIC when the sum
/// overflows the representable instant range — a typo like
/// `handshake_timeout_secs = 18446744073709551615` would take down
/// connection tasks with panic logs. 31 days is far beyond any
/// legitimate timeout, idle timeout or failure-counting window, so the
/// bound rejects only misconfiguration. Validated on both the server
/// (limits.*) and the client side; `read_headers` additionally uses
/// checked_add as defense in depth.
pub const MAX_CONFIG_DURATION_SECS: u64 = 31 * 24 * 60 * 60;

pub fn validate_client_config(config: &ClientConfig) -> Result<(), String> {
    // Strict address parsing: a typo'd port fails here, not after
    // reconnecting forever.
    parse_server_addr(&config.server_addr)?;
    if !is_valid_client_label(&config.client_id) {
        return Err(format!(
            "invalid client_id {:?}: must be 1-{} bytes and free of control characters",
            config.client_id,
            crate::MAX_CLIENT_LABEL_LEN
        ));
    }
    // #77: the token is interpolated raw into the Authorization header —
    // control characters would be header injection (self-harm via one's
    // own config, but fail fast). The 32-char minimum is enforced
    // server-side too; the client should fail at startup with a clear
    // message instead of looping on a confusing 401.
    if config.token.is_empty() || config.token.chars().any(|c| c.is_control()) {
        return Err("auth token must be non-empty and free of control characters".to_string());
    }
    if config.token.len() < 32 {
        return Err(format!(
            "auth token too short ({} bytes, minimum 32 bytes)",
            config.token.len()
        ));
    }
    // #212: ca_cert_only without ca_cert would trust nothing at all —
    // every dial would fail. Fail fast at startup instead.
    if config.ca_cert_only && config.ca_cert.is_none() {
        return Err("ca_cert_only requires ca_cert (#212)".to_string());
    }
    if config.routes.is_empty() {
        return Err("at least one [[routes]] entry is required".to_string());
    }
    if config.backend_connect_timeout_secs == 0 {
        return Err("backend_connect_timeout_secs must be > 0".to_string());
    }
    // #114: the client's liveness timeout is configurable now.
    if config.liveness_timeout_secs == 0 {
        return Err("liveness_timeout_secs must be > 0".to_string());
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
            return Err(format!(
                "{name} must be <= {MAX_CONFIG_DURATION_SECS} (31 days)"
            ));
        }
    }
    // #137/#176 step 4: the base knob must be positive (0 would derive
    // a zero inbound cap and drop every visitor stream silently), and
    // the DERIVED cap must fit Tokio's semaphore permit bound.
    if config.expected_visitors_per_client == 0 {
        return Err("expected_visitors_per_client must be > 0".to_string());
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
        return Err(format!(
            "expected_visitors_per_client must be <= {} (derived max_inbound_streams = 4×V must fit its u32 consumer)",
            u32::MAX as usize / 4
        ));
    }
    // #66: unified routes — hostname (if present) must be valid, route
    // keys must be unique, backends must parse. (Server-side listener and
    // grant checks happen at registration.)
    let mut keys = std::collections::HashSet::new();
    for r in &config.routes {
        if let Some(host) = &r.edge.hostname {
            if !is_valid_hostname(host) {
                return Err(format!("invalid route hostname {host:?}"));
            }
        }
        // #142: compare NORMALIZED keys — case/trailing-dot variants of the
        // same host must not pass as distinct routes (lookups, conflicts and
        // backend resolution all use the normalized canonical form).
        if !keys.insert(r.edge.normalized()) {
            return Err(format!(
                "duplicate route edge {:?}",
                crate::format_edge(&r.edge)
            ));
        }
        validate_backend(&r.backend)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RouteConfig;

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
            log: crate::logging::LogConfig::default(),
            routes: vec![RouteConfig {
                edge: crate::parse_edge("app.example.com").unwrap(),
                backend: "127.0.0.1:3000".to_string(),
                proxy_protocol: crate::ProxyMode::Off,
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
    fn semaphore_permit_boundary_is_enforced() {
        let mut c = valid();
        c.expected_visitors_per_client = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
            .contains("expected_visitors_per_client must be > 0"));

        // The semaphore helper enforces Tokio's permit bound directly.
        // Note: through the V knob this bound is unreachable on 64-bit —
        // the tighter u32 consumer bound (#226, next test) binds first —
        // so it is tested here at the helper level as defense in depth.
        assert!(validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS).is_ok());
        let error = validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS + 1)
            .unwrap_err();
        assert!(error.contains("Tokio semaphore maximum"), "{error}");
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
            .contains("client_id"));

        let mut c = valid();
        c.token = String::new();
        assert!(validate_client_config(&c).unwrap_err().contains("token"));
    }

    #[test]
    fn rejects_token_with_control_characters() {
        // #77: the token is interpolated raw into the Authorization
        // header — CRLF would be header injection.
        let mut c = valid();
        c.token = "0123456789abcdef0123456789ab\r\nX-Evil: 1".to_string();
        assert!(validate_client_config(&c)
            .unwrap_err()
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
            .contains("too short"));
    }

    #[test]
    fn rejects_ca_cert_only_without_ca_cert() {
        // #212: ca_cert_only without ca_cert would trust nothing at all.
        let mut c = valid();
        c.ca_cert_only = true;
        assert!(validate_client_config(&c)
            .unwrap_err()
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
            let err = validate_client_config(&c).unwrap_err();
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

        let rule = crate::AuthRule {
            id: None,
            token: c.token.clone(),
            token_sha256: None,
            allowed_hostnames: vec!["*.example.com".to_string()],
            allowed_tcp_ports: vec![],
        };
        let dbg = format!("{rule:?}");
        assert!(!dbg.contains(&rule.token), "Debug leaked the token: {dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");

        // #211: the configured hash is redacted too.
        let hashed = crate::AuthRule {
            id: None,
            token: String::new(),
            token_sha256: Some("ab".repeat(32)),
            allowed_hostnames: vec![],
            allowed_tcp_ports: vec![],
        };
        let dbg = format!("{hashed:?}");
        assert!(
            !dbg.contains(&"ab".repeat(32)),
            "Debug leaked the hash: {dbg}"
        );
    }

    #[test]
    fn rejects_empty_routes() {
        let mut c = valid();
        c.routes.clear();
        assert!(validate_client_config(&c).unwrap_err().contains("routes"));
    }

    #[test]
    fn rejects_zero_backend_connect_timeout() {
        let mut c = valid();
        c.backend_connect_timeout_secs = 0;
        assert!(validate_client_config(&c)
            .unwrap_err()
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
        assert_eq!(c.log.format, crate::logging::LogFormat::Human);
        assert_eq!(c.log.level, crate::logging::LogLevel::Info);

        let json = format!("{base}\n[log]\nformat = \"json\"\nlevel = \"debug\"\n");
        let c: ClientConfig = toml::from_str(&json).unwrap();
        assert_eq!(c.log.format, crate::logging::LogFormat::Json);
        assert_eq!(c.log.level, crate::logging::LogLevel::Debug);

        let bad = format!("{base}\n[log]\nformat = \"xml\"\n");
        assert!(toml::from_str::<ClientConfig>(&bad).is_err());
    }

    #[test]
    fn proxy_mode_parses_legacy_bool_and_strings() {
        // #52: backward compatible — existing `proxy_protocol = true`
        // configs keep meaning v1.
        fn mode(toml_field: &str) -> Result<crate::ProxyMode, String> {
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
        assert_eq!(mode("proxy_protocol = true").unwrap(), crate::ProxyMode::V1);
        assert_eq!(
            mode("proxy_protocol = false").unwrap(),
            crate::ProxyMode::Off
        );
        assert_eq!(
            mode("proxy_protocol = \"off\"").unwrap(),
            crate::ProxyMode::Off
        );
        assert_eq!(
            mode("proxy_protocol = \"v1\"").unwrap(),
            crate::ProxyMode::V1
        );
        assert_eq!(
            mode("proxy_protocol = \"v2\"").unwrap(),
            crate::ProxyMode::V2
        );
        assert_eq!(
            mode("proxy_protocol = \"v2-ssl\"").unwrap(),
            crate::ProxyMode::V2Ssl
        );
        // Absent field defaults to off.
        assert_eq!(mode("").unwrap(), crate::ProxyMode::Off);
        assert!(mode("proxy_protocol = \"bogus\"").is_err());
    }

    #[test]
    fn rejects_invalid_route_hostname() {
        let mut c = valid();
        // Syntactically parseable, but not a valid hostname — validation
        // catches it, not the grammar parser.
        c.routes[0].edge = crate::parse_edge("bad host!").unwrap();
        assert!(validate_client_config(&c).unwrap_err().contains("hostname"));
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
            edge: crate::parse_edge(":25").unwrap(),
            backend: "127.0.0.1:2525".to_string(),
            proxy_protocol: crate::ProxyMode::V2,
        });
        assert!(validate_client_config(&c).is_ok());
    }

    #[test]
    fn rejects_duplicate_route_keys() {
        // Same key written two ways: bare host and explicit :443.
        let mut c = valid();
        c.routes.push(RouteConfig {
            edge: crate::parse_edge("app.example.com:443").unwrap(),
            backend: "127.0.0.1:3001".to_string(),
            proxy_protocol: crate::ProxyMode::Off,
        });
        assert!(validate_client_config(&c)
            .unwrap_err()
            .contains("duplicate route edge"));
        // Duplicate port-only key.
        let mut c = valid();
        for backend in ["127.0.0.1:25", "127.0.0.1:26"] {
            c.routes.push(RouteConfig {
                edge: crate::parse_edge(":25").unwrap(),
                backend: backend.to_string(),
                proxy_protocol: crate::ProxyMode::Off,
            });
        }
        assert!(validate_client_config(&c)
            .unwrap_err()
            .contains("duplicate route edge"));
        // #142: semantically identical keys (case / trailing-dot variants)
        // must also be rejected — they normalize to the same RouteKey.
        let mut c = valid();
        c.routes.push(RouteConfig {
            edge: crate::parse_edge("APP.example.com.").unwrap(),
            backend: "127.0.0.1:3002".to_string(),
            proxy_protocol: crate::ProxyMode::Off,
        });
        assert!(validate_client_config(&c)
            .unwrap_err()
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
}
