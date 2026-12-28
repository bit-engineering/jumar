//! Server config validation (pure function, unit-tested in this file).

use std::collections::HashMap;

use jumar_common::{
    host_matches, is_valid_hostname, normalize_hostname, validate_pattern, AdmissionPolicy,
    ListenerMode, ServerConfig,
};

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

pub fn validate_config(config: &ServerConfig) -> Result<(), String> {
    // #62/#83: listener table — one entry per port, at least one sni-mode
    // listener (the control channel lives on it).
    if config.listeners.is_empty() {
        return Err("at least one [[listeners]] entry is required".into());
    }
    let mut listener_modes: HashMap<u16, ListenerMode> = HashMap::new();
    for l in &config.listeners {
        if l.port == 0 {
            return Err("listener port must be between 1 and 65535".into());
        }
        if l.address.trim().is_empty() {
            return Err(format!(
                "listener port {} has an empty bind address",
                l.port
            ));
        }
        if let Some(existing) = listener_modes.insert(l.port, l.mode) {
            return Err(format!(
                "duplicate listener port {} (modes {} and {})",
                l.port,
                existing.as_str(),
                l.mode.as_str()
            ));
        }
        // #147/#149: a control_only listener never dispatches visitor
        // routes, which only passthrough/sni data paths serve — and
        // passthrough never dispatches to the control route at all.
        if l.admission == AdmissionPolicy::ControlOnly && l.mode != ListenerMode::Sni {
            return Err(format!(
                "listener port {} has admission = \"control_only\" but mode is {} (control_only requires an sni-mode listener)",
                l.port,
                l.mode.as_str()
            ));
        }
        // #169/#176 step 3: a zero handshake cap would drop every
        // connection on the listener — the handshake phase now bounds
        // the pre-dispatch phase of EVERY listener — reject it as a
        // config error instead of silently bricking the port.
        if l.max_handshakes_per_ip == 0 {
            return Err(format!(
                "listener port {} has max_handshakes_per_ip = 0 (must be > 0)",
                l.port
            ));
        }
    }
    if !config.listeners.iter().any(|l| l.mode == ListenerMode::Sni) {
        return Err(
            "at least one sni-mode listener is required (the control channel lives on it)".into(),
        );
    }
    if config.certificates.is_empty() {
        return Err("at least one [[certificates]] entry is required".into());
    }
    let mut zones = std::collections::HashSet::new();
    for c in &config.certificates {
        validate_pattern(&c.zone)?;
        // Reject duplicate zones (SNI picks the first match, so
        // duplicates would silently shadow).
        if !zones.insert(normalize_hostname(&c.zone)) {
            return Err(format!("duplicate certificate zone {:?}", c.zone));
        }
    }
    // #117: distinct zones can still overlap — an exact host covered by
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
                return Err(format!(
                    "certificate zones {a:?} and {b:?} overlap — SNI picks the first match, so one certificate would silently shadow the other"
                ));
            }
        }
    }
    // #66/#83: the control channel address is a route key — hostname
    // mandatory, port default 443 — and its port must be an sni-mode
    // listener (the only TLS-terminating mode).
    let Some(control_host) = config.control.hostname.as_deref() else {
        return Err("control requires a hostname, e.g. \"jumar.example.com:443\"".into());
    };
    let control = normalize_hostname(control_host);
    if !is_valid_hostname(&control) {
        return Err(format!("invalid control hostname {control_host:?}"));
    }
    match listener_modes.get(&config.control.port) {
        None => {
            return Err(format!(
                "control port {} has no configured listener",
                config.control.port
            ));
        }
        Some(m) if *m != ListenerMode::Sni => {
            return Err(format!(
                "control port {} is {} mode; the control channel requires an sni-mode listener",
                config.control.port,
                m.as_str()
            ));
        }
        _ => {}
    }
    if !config
        .certificates
        .iter()
        .any(|c| host_matches(&c.zone, &control))
    {
        return Err(format!(
            "control hostname {control:?} is not covered by any certificate zone"
        ));
    }
    // #58: principal ids must be unique across rules — the explicit `id`
    // or, when absent, the rule's array position. Two rules sharing a
    // principal would silently share route ownership.
    let mut principal_ids = std::collections::HashSet::new();
    let mut tokens: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (i, rule) in config.auth.iter().enumerate() {
        let pid = jumar_common::principal_id(rule, i);
        if !principal_ids.insert(pid.clone()) {
            return Err(format!(
                "duplicate principal id {pid:?} (explicit id or array position)"
            ));
        }
        if let Some(id) = &rule.id {
            if id.is_empty() || id.chars().any(|c| c.is_control()) {
                return Err(format!("auth rule with invalid id {id:?}"));
            }
        }
        if rule.token.is_empty() {
            return Err("auth rule with empty token".into());
        }
        // #116: candidate tokens are trimmed before hashing while rule
        // tokens are hashed raw — a whitespace-padded rule token would
        // resolve as its trimmed twin (credential confusion between two
        // rules). Reject at validation, fail fast. The token itself is
        // never echoed in the error (#115: tokens never logged).
        if rule.token.trim() != rule.token {
            return Err(format!(
                "auth rule {pid:?} token has leading/trailing whitespace"
            ));
        }
        // #31: short tokens are brute-forceable within the rate limits.
        // #124: the minimum is 32 BYTES (UTF-8), not characters — the
        // message must say bytes (THREAT-MODEL aligned in the docs pass).
        if rule.token.len() < 32 {
            return Err(format!(
                "auth rule token too short ({} bytes, minimum 32 bytes)",
                rule.token.len()
            ));
        }
        if rule.allowed_hostnames.is_empty() && rule.allowed_tcp_ports.is_empty() {
            return Err(
                "auth rule with no grants (allowed_hostnames and allowed_tcp_ports are both empty)"
                    .into(),
            );
        }
        for p in &rule.allowed_hostnames {
            validate_pattern(p)?;
        }
        // #62: TCP port grants are a strict allowlist — the port must be a
        // configured passthrough listener.
        for p in &rule.allowed_tcp_ports {
            if *p == 0 {
                return Err(format!("auth rule grants invalid tcp port {p}"));
            }
            match listener_modes.get(p) {
                None => {
                    return Err(format!(
                        "auth rule grants tcp port {p} but no listener is configured for it"
                    ));
                }
                Some(m) if *m != ListenerMode::Passthrough => {
                    return Err(format!(
                        "auth rule grants tcp port {p} but its listener mode is {} (only passthrough ports accept TCP routes)",
                        m.as_str()
                    ));
                }
                _ => {}
            }
        }
        // #80: a token may appear in exactly ONE [[auth]] rule. Two rules
        // sharing a token would have different principal ids, and the
        // principals map insert would silently make the last rule win —
        // the token's identity becomes ambiguous. Fail fast instead.
        // (One token shared by several CLIENTS is fine — that is one rule
        // used by many clients, not two rules.)
        if !tokens.insert(rule.token.as_str()) {
            return Err("duplicate token in [[auth]] rules".to_string());
        }
    }
    // Limits of zero would lock the edge down completely — reject them as
    // config errors instead of silently bricking the server.
    let l = &config.limits;
    for (name, v) in [
        ("header_timeout_secs", l.header_timeout_secs),
        ("tls_handshake_timeout_secs", l.tls_handshake_timeout_secs),
        ("auth_fail_window_secs", l.auth_fail_window_secs),
        ("liveness_timeout_secs", l.liveness_timeout_secs),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
        }
        // #208: upper bound — an overflowing duration would panic
        // Instant arithmetic in connection tasks (see
        // jumar_common::config::MAX_CONFIG_DURATION_SECS).
        if v > jumar_common::config::MAX_CONFIG_DURATION_SECS {
            return Err(format!(
                "limits.{name} must be <= {} (31 days)",
                jumar_common::config::MAX_CONFIG_DURATION_SECS
            ));
        }
    }
    // #208: stream_idle_timeout_secs may be 0 (explicit opt-out for
    // long-lived streams), so only the upper bound applies.
    if l.stream_idle_timeout_secs > jumar_common::config::MAX_CONFIG_DURATION_SECS {
        return Err(format!(
            "limits.stream_idle_timeout_secs must be <= {} (31 days)",
            jumar_common::config::MAX_CONFIG_DURATION_SECS
        ));
    }
    for (name, v) in [
        ("max_connections_per_ip", l.max_connections_per_ip),
        ("max_streams_per_client", l.max_streams_per_client),
        ("max_routes_per_snapshot", l.max_routes_per_snapshot),
        ("max_owners_per_principal", l.max_owners_per_principal),
        ("max_control_connections", l.max_control_connections),
        (
            "max_control_connections_per_principal",
            l.max_control_connections_per_principal,
        ),
        ("max_data_connections", l.max_data_connections),
        ("max_control_handshakes", l.max_control_handshakes),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
        }
    }
    // #185: every server value used to size a Tokio semaphore must fit
    // Tokio's permit bound, not only be non-zero.
    for (name, value) in [
        ("limits.max_streams_per_client", l.max_streams_per_client),
        ("limits.max_control_connections", l.max_control_connections),
        ("limits.max_data_connections", l.max_data_connections),
        ("limits.max_control_handshakes", l.max_control_handshakes),
    ] {
        jumar_common::config::validate_semaphore_permits(name, value)?;
    }
    // #184: the control machine stores this cap as u32. Reject values that
    // would truncate in the adapter instead of silently changing the hard
    // cap (2^32 used to become zero and fall back to the minimum 256).
    if l.max_routes_per_snapshot > u32::MAX as usize {
        return Err(format!(
            "limits.max_routes_per_snapshot must be <= {}",
            u32::MAX
        ));
    }
    for (name, v) in [
        ("control_rate_per_min", l.control_rate_per_min),
        ("conn_rate_per_sec", l.conn_rate_per_sec),
        ("auth_fail_threshold", l.auth_fail_threshold),
    ] {
        if v == 0 {
            return Err(format!("limits.{name} must be > 0"));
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
        validate_config(&toml::from_str(toml).unwrap())
    }

    #[test]
    fn valid_config_passes() {
        assert!(check(VALID).is_ok());
        assert!(check(&format!("{VALID}\n[limits]\nheader_timeout_secs = 5\n")).is_ok());
    }

    #[test]
    fn overflowing_durations_are_rejected() {
        // #208: a duration typo (u64::MAX) would panic Instant
        // arithmetic in connection tasks — validation must reject it.
        for knob in [
            "header_timeout_secs",
            "tls_handshake_timeout_secs",
            "auth_fail_window_secs",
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
            "{VALID}\n[limits]\nheader_timeout_secs = {}\n",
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
        assert!(validate_config(&cfg).unwrap_err().contains("certificates"));
    }

    #[test]
    fn rejects_duplicate_zones() {
        let toml = format!("{VALID}\n[[certificates]]\nzone = \"*.example.com\"\ncert_file = \"a\"\nkey_file = \"b\"\n");
        assert!(check(&toml).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn rejects_overlapping_zones() {
        // #117: an exact host covered by a configured wildcard zone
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
        // A passthrough port cannot host the control channel (#83).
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
        // #116: candidate tokens are trimmed before hashing but rule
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
        // The error must not echo the token itself (#115).
        let err = check(&trailing).unwrap_err();
        assert!(!err.contains("0123456789abcdef"));
    }

    #[test]
    fn rejects_duplicate_principal_ids() {
        // #58: two rules with the same explicit id would share ownership.
        let dup = format!(
            "{VALID}\n[[auth]]\nid = \"dup\"\ntoken = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nallowed_hostnames = [\"a.example.com\"]\n[[auth]]\nid = \"dup\"\ntoken = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nallowed_hostnames = [\"b.example.com\"]\n"
        );
        assert!(check(&dup).unwrap_err().contains("duplicate principal id"));
    }

    #[test]
    fn rejects_id_colliding_with_array_position() {
        // #58: VALID's rule sits at position 0 (principal "0"); a second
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
        // #80: a token in two rules is ambiguous (different principal ids,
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
    fn rejects_zero_limits() {
        let toml = format!("{VALID}\n[limits]\nmax_connections_per_ip = 0\n");
        assert!(check(&toml).unwrap_err().contains("must be > 0"));
        // #125: the global data-connection cap is validated too.
        let toml = format!("{VALID}\n[limits]\nmax_data_connections = 0\n");
        assert!(check(&toml).unwrap_err().contains("must be > 0"));
    }

    #[test]
    fn snapshot_route_cap_validates_u32_boundary() {
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.limits.max_routes_per_snapshot = 0;
        assert!(validate_config(&cfg)
            .unwrap_err()
            .contains("max_routes_per_snapshot must be > 0"));

        cfg.limits.max_routes_per_snapshot = u32::MAX as usize;
        assert!(validate_config(&cfg).is_ok());

        #[cfg(target_pointer_width = "64")]
        {
            cfg.limits.max_routes_per_snapshot = (u64::from(u32::MAX) + 1) as usize;
            assert!(validate_config(&cfg)
                .unwrap_err()
                .contains("max_routes_per_snapshot must be <="));
        }
    }

    #[test]
    fn semaphore_caps_validate_tokio_upper_bound() {
        type Setter = fn(&mut jumar_common::LimitsConfig, usize);
        let setters: [(&str, Setter); 4] = [
            ("limits.max_streams_per_client", |c, v| {
                c.max_streams_per_client = v
            }),
            ("limits.max_control_connections", |c, v| {
                c.max_control_connections = v
            }),
            ("limits.max_data_connections", |c, v| {
                c.max_data_connections = v
            }),
            ("limits.max_control_handshakes", |c, v| {
                c.max_control_handshakes = v
            }),
        ];
        for (name, set) in setters {
            let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
            set(&mut cfg.limits, tokio::sync::Semaphore::MAX_PERMITS);
            assert!(validate_config(&cfg).is_ok(), "{name} maximum must pass");
            set(&mut cfg.limits, tokio::sync::Semaphore::MAX_PERMITS + 1);
            let error = validate_config(&cfg).unwrap_err();
            assert!(error.contains(name), "{name}: {error}");
            assert!(error.contains("Tokio semaphore maximum"), "{error}");
        }
    }

    #[test]
    fn data_connection_cap_defaults_and_parses() {
        // #125: absent → generous default; explicit value parses.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.limits.max_data_connections, 4096);
        let cfg: ServerConfig =
            toml::from_str(&format!("{VALID}\n[limits]\nmax_data_connections = 100\n")).unwrap();
        assert_eq!(cfg.limits.max_data_connections, 100);
    }

    #[test]
    fn per_principal_control_cap_defaults_and_parses() {
        // #154: absent → 32 (decoupled from max_owners_per_principal);
        // explicit value parses; zero is rejected like the other caps.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.limits.max_control_connections_per_principal, 32);
        assert_eq!(cfg.limits.max_owners_per_principal, 256);
        let cfg: ServerConfig = toml::from_str(&format!(
            "{VALID}\n[limits]\nmax_control_connections_per_principal = 100\n"
        ))
        .unwrap();
        assert_eq!(cfg.limits.max_control_connections_per_principal, 100);
        let toml = format!("{VALID}\n[limits]\nmax_control_connections_per_principal = 0\n");
        assert!(check(&toml)
            .unwrap_err()
            .contains("max_control_connections_per_principal must be > 0"));
    }

    #[test]
    fn requires_at_least_one_listener() {
        let mut cfg: ServerConfig = toml::from_str(VALID).unwrap();
        cfg.listeners.clear();
        assert!(validate_config(&cfg).unwrap_err().contains("listeners"));
    }

    #[test]
    fn requires_an_sni_mode_listener() {
        // The control channel is served on sni-mode listeners only (#83).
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
        // VALID's listener 443 is sni-mode (#83).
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
        // #147/#149: absent → data_capped; explicit values parse.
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
        // #147/#149: passthrough never dispatches to the control route.
        let toml = format!(
            "{VALID}\n[[listeners]]\nport = 25\nmode = \"passthrough\"\nadmission = \"control_only\"\n"
        );
        assert!(check(&toml)
            .unwrap_err()
            .contains("control_only requires an sni-mode listener"));
    }

    #[test]
    fn handshake_knobs_default_and_validate() {
        // #169: defaults — per-listener handshake cap 8, global
        // backstop 1024; explicit values parse; zero is rejected.
        let cfg: ServerConfig = toml::from_str(VALID).unwrap();
        assert_eq!(cfg.listeners[0].max_handshakes_per_ip, 8);
        assert_eq!(cfg.limits.max_control_handshakes, 1024);

        let toml = VALID.replace(
            "mode = \"sni\"",
            "mode = \"sni\"\nadmission = \"control_only\"\nmax_handshakes_per_ip = 32",
        );
        let cfg: ServerConfig = toml::from_str(&toml).unwrap();
        assert_eq!(cfg.listeners[0].max_handshakes_per_ip, 32);
        assert!(check(&toml).is_ok());

        // Zero handshake cap on any listener would drop every
        // connection — rejected as a config error (the handshake phase
        // bounds every listener's pre-dispatch phase since #176 step 3).
        let toml = VALID.replace(
            "mode = \"sni\"",
            "mode = \"sni\"\nmax_handshakes_per_ip = 0",
        );
        assert!(check(&toml)
            .unwrap_err()
            .contains("max_handshakes_per_ip = 0"));

        let toml = format!("{VALID}\n[limits]\nmax_control_handshakes = 0\n");
        assert!(check(&toml)
            .unwrap_err()
            .contains("limits.max_control_handshakes must be > 0"));
    }
}
