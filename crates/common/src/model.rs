//! Shared model types: the routing key, edge grammar, hostname
//! matching and the client-label rule — the vocabulary both binaries
//! share. Role-specific config types live in the owning crates
//! (server/src/config.rs, client/src/config.rs).

use serde::Deserialize;

use crate::config::ConfigError;

/// Max length of a client-chosen ownership label: bounds the
/// per-connection memory an authenticated client can pin on the server.
pub const MAX_CLIENT_LABEL_LEN: usize = 128;

/// A client-chosen ownership label (sent in the v4 `Hello` message;
/// pre-v4 it was the X-Jumar-Client header). Any non-empty value
/// up to MAX_CLIENT_LABEL_LEN bytes is allowed — internal pseudo-owners
/// are represented as `None` in the routing table, so they can never
/// collide with an external label. Header safety is enforced: no CR/LF
/// or other control characters. also rejects the log-unsafe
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

// ---------------------------------------------------------------------------
// Wire protocol version (see docs/PROTOCOL.md)
// ---------------------------------------------------------------------------

/// Control protocol version negotiated via the HTTP Upgrade header.
/// v4 (PROTOCOL.md §3): protobuf control channel on a dedicated client-opened
/// yamux stream; protobuf StreamOpenV4 data frames (see `control` module).
/// Pre-v4 versions were removed in 0.4.0 (flag day, PROTOCOL.md §9).
pub const CONTROL_PROTOCOL_V4: &str = "jumar-control-v4";

/// Routing key: the edge port plus the optional hostname. Every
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

/// Port for host routes without an explicit port: 443 was the only
/// server port when host-only routing existed.
pub const DEFAULT_ROUTE_PORT: u16 = 443;

/// Strict port rule shared by the route/server/backend parsers:
/// ASCII digits only, 1-65535 — `u16::from_str` also accepts a leading
/// '+', which config validation must reject. The Err reason is a fixed
/// string ("numeric" / "range") that callers map to their own messages.
/// Host-splitting semantics intentionally stay per-context (route keys
/// allow `:port` and default ports, server_addr rejects bare IPv6, the
/// wire peer parser is defensive) — only the port rule is unified.
pub fn parse_port_strict(port: &str) -> Result<u16, &'static str> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("numeric");
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err("range"),
        Ok(p) => Ok(p),
    }
}

/// Parse an `edge` config value / route identity:
/// - `host`       → host route, port 443 (default-port form)
/// - `host:port`  → host route on an explicit port
/// - `:port`      → port-only route (leading colon mandatory, so bare
///   numeric strings stay hostnames)
///
/// Syntactic only — hostname validity is checked by config/registration
/// validation. Errors are clear and fail fast.
pub fn parse_edge(value: &str) -> Result<RouteKey, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ConfigError::parse("empty route value".to_string()));
    }
    match value.rsplit_once(':') {
        None => Ok(RouteKey {
            port: DEFAULT_ROUTE_PORT,
            hostname: Some(value.to_string()),
        }),
        Some((host, port)) => {
            if port.is_empty() {
                return Err(ConfigError::parse(format!(
                    "missing port after ':' in {value:?}"
                )));
            }
            // shared strict port rule (the client config parsers use
            // the same) — u16::from_str also accepts a leading '+'.
            let port = parse_port_strict(port).map_err(|reason| match reason {
                "numeric" => ConfigError::parse(format!("invalid port {port:?} in {value:?}")),
                _ => ConfigError::parse(format!("port must be 1-65535 in {value:?}")),
            })?;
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
/// limit — a longer label can never resolve), total length ≤ 253.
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
pub fn validate_pattern(pattern: &str) -> Result<(), ConfigError> {
    let p = normalize_hostname(pattern);
    if let Some(zone) = p.strip_prefix("*.") {
        if !is_valid_hostname(zone) {
            return Err(ConfigError::Validation(format!(
                "invalid wildcard zone in pattern {pattern:?}"
            )));
        }
    } else if !is_valid_hostname(&p) {
        return Err(ConfigError::Validation(format!(
            "invalid hostname pattern {pattern:?}"
        )));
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
        // DNS labels are at most 63 bytes — longer can never resolve.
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
        // length cap
        assert!(is_valid_client_label(&"a".repeat(MAX_CLIENT_LABEL_LEN)));
        assert!(!is_valid_client_label(
            &"a".repeat(MAX_CLIENT_LABEL_LEN + 1)
        ));
        // format-control characters are rejected — including
        // U+0600, U+180E, tag characters
        // and ZWJ/variation selectors (emoji ZWJ labels are rejected;
        // labels are operator-chosen identifiers, see CHANGELOG 0.4.0).
        assert!(!is_valid_client_label("bad\u{0600}label"));
        assert!(!is_valid_client_label("bad\u{180E}label"));
        // Mongolian free variation selectors, including FVS4 (U+180F,
        // category Mn, outside Cf) — the gap the range once missed.
        assert!(!is_valid_client_label("bad\u{180B}label"));
        assert!(!is_valid_client_label("bad\u{180F}label"));
        assert!(!is_valid_client_label("bad\u{E0001}label"));
        assert!(!is_valid_client_label("bad\u{E0020}label"));
        assert!(!is_valid_client_label("family\u{200D}emoji"));
        assert!(!is_valid_client_label("emoji\u{FE0F}selector"));
        // supplementary variation selectors (category Mn, outside
        // Cf) — both range boundaries.
        assert!(!is_valid_client_label("bad\u{E0100}label"));
        assert!(!is_valid_client_label("bad\u{E01EF}label"));
        // Ordinary international text remains valid.
        assert!(is_valid_client_label("Grüße-München"));
        assert!(is_valid_client_label("client-🔒"));
    }
}
