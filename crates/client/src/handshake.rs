//! The control handshake (v4, PROTOCOL.md §3.1, option A1): HTTP/1.1
//! Upgrade with Bearer auth and version negotiation ONLY. Identity
//! (client_id) moves into the Hello message on the control stream; routes
//! into RouteSnapshot messages. Both are pure functions (no I/O) so they
//! are unit-testable; the connection module maps outcomes to log lines
//! and control flow.

use std::time::Duration;

use jumar_common::CONTROL_PROTOCOL_V4;

/// Build the control handshake request: HTTP/1.1 Upgrade with Bearer auth
/// and the v4 version offer. No X-Jumar-Client / X-Jumar-Route headers
/// anymore (PROTOCOL.md §3.1).
pub fn build_handshake_request(host: &str, token: &str) -> String {
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: Upgrade\r\nUpgrade: {CONTROL_PROTOCOL_V4}\r\n\r\n"
    )
}

/// Outcome of parsing the server's handshake response.
#[derive(Debug)]
pub enum HandshakeOutcome {
    /// 101 with our protocol version echoed back.
    Upgraded,
    /// 429/503: reconnect after `retry_after` (Retry-After honored, #21).
    /// `status` is kept as received so log output stays unchanged.
    Throttled {
        status: Option<u16>,
        retry_after: Option<Duration>,
    },
}

/// Failure classes of the handshake-response parse (#249): callers can
/// match on the variant instead of matching error strings. Display
/// renders the EXACT log message the parse always produced, so the
/// connection layer's log output is unchanged.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// The response bytes are not a parseable HTTP response.
    #[error("{0}")]
    Malformed(String),
    /// 101 without our protocol version echoed back — an older server
    /// would speak a wire format we cannot parse.
    #[error("{0}")]
    Negotiation(String),
    /// 401: the server rejected the token.
    #[error("{0}")]
    Rejected(String),
    /// 400: the server refused the handshake (X-Jumar-Error detail).
    #[error("{0}")]
    Refused(String),
    /// Any other status code.
    #[error("{0}")]
    UnexpectedStatus(String),
}

/// Parse the handshake response headers. `Err` carries the exact log
/// message for a failed handshake. Pure: no I/O, unit-tested.
pub fn parse_handshake_response(buf: &[u8]) -> Result<HandshakeOutcome, HandshakeError> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let status = match resp.parse(buf) {
        Ok(httparse::Status::Complete(_)) => resp.code,
        _ => {
            return Err(HandshakeError::Malformed(
                "malformed handshake response".to_string(),
            ))
        }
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
            // server would speak a wire format we cannot parse.
            match header("upgrade").as_deref() {
                Some(CONTROL_PROTOCOL_V4) => Ok(HandshakeOutcome::Upgraded),
                other => Err(HandshakeError::Negotiation(format!(
                    "server did not negotiate {CONTROL_PROTOCOL_V4} (got {other:?}) — upgrade the server first"
                ))),
            }
        }
        Some(401) => Err(HandshakeError::Rejected(
            "server rejected the token (401)".to_string(),
        )),
        Some(400) => Err(HandshakeError::Refused(format!(
            "server refused the control handshake (400){}",
            header("x-jumar-error")
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        ))),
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
        other => Err(HandshakeError::UnexpectedStatus(format!(
            "unexpected handshake status {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_request_has_auth_and_version_only() {
        let req = build_handshake_request("edge.example.com", "secret-token");
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: edge.example.com\r\n"));
        assert!(req.contains("Authorization: Bearer secret-token\r\n"));
        assert!(req.contains("Upgrade: jumar-control-v4\r\n"));
        // v4: no identity or route headers anymore (PROTOCOL.md §3.1).
        assert!(!req.contains("X-Jumar-Client"));
        assert!(!req.contains("X-Jumar-Route"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn handshake_response_101_v4() {
        let buf = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {CONTROL_PROTOCOL_V4}\r\nConnection: Upgrade\r\n\r\n"
        );
        assert!(matches!(
            parse_handshake_response(buf.as_bytes()).unwrap(),
            HandshakeOutcome::Upgraded
        ));
    }

    #[test]
    fn handshake_response_101_without_v4_echo_fails() {
        // An older (v3) server would speak a wire format we cannot parse —
        // fail with a clear upgrade-the-server message.
        let buf =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: jumar-control-v3\r\n\r\n".to_string();
        let err = parse_handshake_response(buf.as_bytes()).unwrap_err();
        // #249: the failure class is matchable, the text unchanged.
        assert!(matches!(err, HandshakeError::Negotiation(_)));
        assert!(err.to_string().contains("did not negotiate"), "{err}");
        assert!(
            err.to_string().contains("upgrade the server first"),
            "{err}"
        );
        let buf = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        assert!(parse_handshake_response(buf).is_err());
    }

    #[test]
    fn handshake_response_error_statuses() {
        let err = parse_handshake_response(b"HTTP/1.1 401 Unauthorized\r\n\r\n").unwrap_err();
        assert!(matches!(err, HandshakeError::Rejected(_)));
        assert_eq!(err.to_string(), "server rejected the token (401)");
        let err = parse_handshake_response(
            b"HTTP/1.1 400 Bad Request\r\nX-Jumar-Error: unsupported protocol version\r\n\r\n",
        )
        .unwrap_err();
        assert!(matches!(err, HandshakeError::Refused(_)));
        assert!(err.to_string().contains("400"), "{err}");
        assert!(
            err.to_string().contains("unsupported protocol version"),
            "{err}"
        );
        let err =
            parse_handshake_response(b"HTTP/1.1 500 Internal Server Error\r\n\r\n").unwrap_err();
        assert!(matches!(err, HandshakeError::UnexpectedStatus(_)));
        assert!(
            err.to_string().contains("unexpected handshake status"),
            "{err}"
        );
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
