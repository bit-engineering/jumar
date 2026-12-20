//! The control handshake: request build and response parse. Both are pure
//! functions (no I/O) so they are unit-testable; the connection module
//! maps the outcomes to log lines and control flow.

use std::time::Duration;

use jumar_common::{normalize_hostname, RouteConfig, TcpRouteConfig, CONTROL_PROTOCOL_V3};

/// Build the control handshake request: HTTP/1.1 Upgrade with Bearer auth,
/// the client label, and one X-Jumar-Route / X-Jumar-TCP-Route header per
/// route (hostnames normalized). Pure; unit-tested.
pub fn build_handshake_request(
    host: &str,
    token: &str,
    client_id: &str,
    routes: &[RouteConfig],
    tcp_routes: &[TcpRouteConfig],
) -> String {
    let mut request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nX-Jumar-Client: {client_id}\r\nConnection: Upgrade\r\nUpgrade: {CONTROL_PROTOCOL_V3}\r\n"
    );
    for r in routes {
        request.push_str(&format!(
            "X-Jumar-Route: {}\r\n",
            normalize_hostname(&r.hostname)
        ));
    }
    for r in tcp_routes {
        request.push_str(&format!("X-Jumar-TCP-Route: {}\r\n", r.port));
    }
    request.push_str("\r\n");
    request
}

/// Outcome of parsing the server's handshake response.
#[derive(Debug)]
pub enum HandshakeOutcome {
    /// 101 with our protocol version echoed back.
    Upgraded {
        accepted: Option<String>,
        rejected: Option<String>,
    },
    /// 429/503: reconnect after `retry_after` (Retry-After honored, #21).
    /// `status` is kept as received so log output stays unchanged.
    Throttled {
        status: Option<u16>,
        retry_after: Option<Duration>,
    },
}

/// Parse the handshake response headers. `Err` carries the exact log
/// message for a failed handshake. Pure: no I/O, unit-tested.
pub fn parse_handshake_response(buf: &[u8]) -> Result<HandshakeOutcome, String> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let status = match resp.parse(buf) {
        Ok(httparse::Status::Complete(_)) => resp.code,
        _ => return Err("malformed handshake response".to_string()),
    };
    let header = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::to_string)
    };
    match status {
        Some(101) => {
            // Verify the server echoed our protocol version — an older
            // server would send frames we cannot parse.
            match header("upgrade").as_deref() {
                Some(CONTROL_PROTOCOL_V3) => Ok(HandshakeOutcome::Upgraded {
                    accepted: header("x-jumar-accepted"),
                    rejected: header("x-jumar-rejected"),
                }),
                other => Err(format!(
                    "server did not negotiate {CONTROL_PROTOCOL_V3} (got {other:?}) — upgrade the server first"
                )),
            }
        }
        Some(401) => Err("server rejected the token (401)".to_string()),
        Some(400) | Some(403) => Err(format!(
            "server refused the control connection ({status:?}), rejected: {}{}",
            header("x-jumar-rejected").unwrap_or_default(),
            header("x-jumar-error")
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        )),
        Some(429) | Some(503) => {
            // #21: honor the server's Retry-After (seconds) as the
            // reconnect delay instead of the exponential backoff.
            let retry_after = header("retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            Ok(HandshakeOutcome::Throttled {
                status,
                retry_after,
            })
        }
        other => Err(format!("unexpected handshake status {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(hostname: &str) -> RouteConfig {
        RouteConfig {
            hostname: hostname.to_string(),
            backend: "127.0.0.1:3000".to_string(),
            proxy_protocol: jumar_common::ProxyMode::Off,
        }
    }

    #[test]
    fn handshake_request_has_auth_label_routes_and_terminator() {
        let tcp = TcpRouteConfig {
            port: 25,
            backend: "127.0.0.1:2525".to_string(),
            proxy_protocol: jumar_common::ProxyMode::Off,
        };
        let req = build_handshake_request(
            "edge.example.com",
            "secret-token",
            "stack-a",
            &[route("App.Example.COM"), route("toolb.example.com")],
            &[tcp],
        );
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: edge.example.com\r\n"));
        assert!(req.contains("Authorization: Bearer secret-token\r\n"));
        assert!(req.contains("X-Jumar-Client: stack-a\r\n"));
        assert!(req.contains("Upgrade: jumar-control-v3\r\n"));
        // Route hostnames are normalized.
        assert!(req.contains("X-Jumar-Route: app.example.com\r\n"));
        assert!(req.contains("X-Jumar-Route: toolb.example.com\r\n"));
        assert_eq!(req.matches("X-Jumar-Route:").count(), 2);
        // #63: TCP routes go out as X-Jumar-TCP-Route headers.
        assert!(req.contains("X-Jumar-TCP-Route: 25\r\n"));
        assert_eq!(req.matches("X-Jumar-TCP-Route:").count(), 1);
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn handshake_response_101_v3_with_route_results() {
        let buf = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {CONTROL_PROTOCOL_V3}\r\nConnection: Upgrade\r\nX-Jumar-Accepted: a.example.com, tcp:25\r\nX-Jumar-Rejected: b.example.com:conflict\r\n\r\n"
        );
        match parse_handshake_response(buf.as_bytes()).unwrap() {
            HandshakeOutcome::Upgraded { accepted, rejected } => {
                assert_eq!(accepted.as_deref(), Some("a.example.com, tcp:25"));
                assert_eq!(rejected.as_deref(), Some("b.example.com:conflict"));
            }
            _ => panic!("expected Upgraded"),
        }
    }

    #[test]
    fn handshake_response_101_without_v3_echo_fails() {
        // An older (v2) server would send StreamHello frames we cannot
        // parse — fail with a clear upgrade-the-server message.
        let buf = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: jumar-control-v2\r\n\r\n".to_string();
        let err = parse_handshake_response(buf.as_bytes()).unwrap_err();
        assert!(err.contains("did not negotiate"), "{err}");
        assert!(err.contains("upgrade the server first"), "{err}");
        let buf = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        assert!(parse_handshake_response(buf).is_err());
    }

    #[test]
    fn handshake_response_error_statuses() {
        assert_eq!(
            parse_handshake_response(b"HTTP/1.1 401 Unauthorized\r\n\r\n").unwrap_err(),
            "server rejected the token (401)"
        );
        let err = parse_handshake_response(
            b"HTTP/1.1 403 Forbidden\r\nX-Jumar-Rejected: a.example.com:conflict\r\n\r\n",
        )
        .unwrap_err();
        assert!(err.contains("Some(403)"), "{err}");
        assert!(err.contains("a.example.com:conflict"), "{err}");
        let err =
            parse_handshake_response(b"HTTP/1.1 500 Internal Server Error\r\n\r\n").unwrap_err();
        assert!(err.contains("unexpected handshake status"), "{err}");
        assert!(parse_handshake_response(b"garbage").is_err());
    }

    #[test]
    fn handshake_response_throttled_honors_retry_after() {
        match parse_handshake_response(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\r\n")
            .unwrap()
        {
            HandshakeOutcome::Throttled {
                status,
                retry_after,
            } => {
                assert_eq!(status, Some(429));
                assert_eq!(retry_after, Some(Duration::from_secs(30)));
            }
            _ => panic!("expected Throttled"),
        }
        // No Retry-After header -> no server-directed delay.
        match parse_handshake_response(b"HTTP/1.1 503 Service Unavailable\r\n\r\n").unwrap() {
            HandshakeOutcome::Throttled { retry_after, .. } => assert_eq!(retry_after, None),
            _ => panic!("expected Throttled"),
        }
        // Unparseable Retry-After is ignored, not fatal.
        match parse_handshake_response(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: soon\r\n\r\n",
        )
        .unwrap()
        {
            HandshakeOutcome::Throttled { retry_after, .. } => assert_eq!(retry_after, None),
            _ => panic!("expected Throttled"),
        }
    }
}
