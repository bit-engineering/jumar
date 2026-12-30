//! Minimal HTTP/1.1 helpers shared by the control channel and the edge.

use std::time::Duration;

use tokio::io::AsyncWriteExt;

/// First value of a header (case-insensitive name), as UTF-8.
pub fn header<'h>(headers: &'h [httparse::Header<'h>], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// write with a deadline — a backpressured peer must not hold the
/// handshake task (and its global permit + per-IP guard) indefinitely.
/// Returns false on timeout or I/O error. Generic over AsyncWrite so the
/// backpressure behavior is unit-testable with a duplex stream.
pub async fn write_deadline<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, w.write_all(bytes)).await,
        Ok(Ok(()))
    )
}

/// Pre-built minimal responses, byte-identical to the literals they
/// replace, so every edge status line lives in one place.
pub const RESP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// 429 with Retry-After: 60 — the control-handshake throttle and limit
/// rejections (rate limit, auth throttle, principal/global control caps).
/// Byte-identical to the send_simple format it replaces.
pub const RESP_429: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// 401 for a bad Bearer token. Byte-identical on the wire to the
/// send_401("unauthorized") headers+body it replaces (now one write
/// instead of two).
pub const RESP_401: &[u8] = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized";

/// The response a control-handshake rejection answers with, derived
/// from the logged reason so the two cannot drift apart. None = close
/// without bytes (header deadline, closed connection, local
/// misconfiguration).
pub fn control_response(reason: crate::edge_log::EdgeRejectReason) -> Option<&'static [u8]> {
    use crate::edge_log::EdgeRejectReason::*;
    match reason {
        ControlHeaderTooLarge => Some(RESP_431),
        ControlHeaderUnparseable => Some(RESP_400),
        ControlRateLimit | AuthThrottled | PrincipalConnectionLimit | ControlConnectionLimit => {
            Some(RESP_429)
        }
        AuthFailed => Some(RESP_401),
        UnsupportedVersion => Some(unsupported_version_response().as_bytes()),
        _ => None,
    }
}

// control-handshake response builders — pure functions extracted
// from handle_control so the response shapes are unit-testable without
// any I/O. Byte-identical to the inline formats they replace.

/// 400 for an unsupported Upgrade version (FIXED response — the
/// offered value is NOT reflected. A peer-controlled value in a
/// pre-auth response enabled backpressure permit-holds (Debug escaping
/// amplifies it up to ~6x past the 64 KiB header cap) and Unicode log
/// forging; the peer already knows what it offered).
pub fn unsupported_version_response() -> &'static str {
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\nX-Jumar-Error: unsupported protocol version\r\n\r\n"
}

/// 101 Switching Protocols: echoes the negotiated version so the client
/// can verify it. v4 carries no route results here — registration moved
/// into the control stream (Hello/RouteSnapshot, PROTOCOL.md §3.1).
pub fn switching_protocols_response(protocol: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {protocol}\r\nConnection: Upgrade\r\n\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &'static str, value: &'static str) -> httparse::Header<'static> {
        httparse::Header {
            name,
            value: value.as_bytes(),
        }
    }

    #[test]
    fn header_matches_case_insensitively_and_first_wins() {
        let headers = vec![h("Host", "a.example.com"), h("host", "b.example.com")];
        assert_eq!(header(&headers, "HOST"), Some("a.example.com"));
        assert_eq!(header(&headers, "host"), Some("a.example.com"));
    }

    #[test]
    fn header_returns_none_when_missing() {
        let headers = vec![h("Host", "a.example.com")];
        assert_eq!(header(&headers, "authorization"), None);
    }

    #[test]
    fn header_rejects_non_utf8_values() {
        let headers = vec![httparse::Header {
            name: "X-Bin",
            value: &[0xff, 0xfe],
        }];
        assert_eq!(header(&headers, "x-bin"), None);
    }

    #[test]
    fn unsupported_version_response_is_fixed_without_reflection() {
        // no peer-controlled value in the response.
        let resp = unsupported_version_response();
        assert!(resp.contains("X-Jumar-Error: unsupported protocol version\r\n"));
        assert!(!resp.contains("Some("));
        assert_eq!(resp.matches("HTTP/1.1").count(), 1);
    }

    #[tokio::test]
    async fn write_deadline_releases_on_backpressure() {
        // a peer that never reads must not hold the writer past
        // the deadline; a reading peer writes through.
        let (mut w, mut r) = tokio::io::duplex(64);
        // Fill the 64-byte buffer; the peer never reads.
        use tokio::io::AsyncWriteExt as _;
        w.write_all(&[0u8; 64]).await.unwrap();
        let start = std::time::Instant::now();
        let ok = write_deadline(&mut w, b"x", Duration::from_millis(50)).await;
        assert!(!ok, "backpressured write must time out");
        assert!(start.elapsed() < Duration::from_secs(2));

        let (mut w2, mut r2) = tokio::io::duplex(64);
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let mut buf = [0u8; 16];
            let _ = r2.read_exact(&mut buf).await;
        });
        assert!(write_deadline(&mut w2, b"0123456789abcdef", Duration::from_secs(1)).await);
        reader.await.unwrap();
        let _ = &mut r;
    }

    #[test]
    fn switching_protocols_response_echoes_only_the_version() {
        assert_eq!(
            switching_protocols_response("jumar-control-v4"),
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: jumar-control-v4\r\nConnection: Upgrade\r\n\r\n"
        );
    }
}
