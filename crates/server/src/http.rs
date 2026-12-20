//! Minimal HTTP/1.1 helpers shared by the control channel and the edge.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// First value of a header (case-insensitive name), as UTF-8.
pub fn header<'h>(headers: &'h [httparse::Header<'h>], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// All values of a header (case-insensitive name), as UTF-8.
pub fn header_all<'h>(headers: &'h [httparse::Header<'h>], name: &str) -> Vec<&'h str> {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .collect()
}

pub async fn send_401(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, msg: &str) {
    let body = msg.as_bytes();
    let _ = tls
        .write_all(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await;
    let _ = tls.write_all(body).await;
}

/// Minimal error response with optional extra headers (e.g. Retry-After).
pub async fn send_simple(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    status: &str,
    extra_headers: &str,
) {
    let _ = tls
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
}

/// Pre-built minimal responses, byte-identical to the literals they
/// replace, so every edge status line lives in one place.
pub const RESP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

// #82/C4: control-handshake response builders — pure functions extracted
// from handle_control so the response shapes are unit-testable without
// any I/O. Byte-identical to the inline formats they replace.

/// 400 for an unsupported Upgrade version (echoes the offered value).
pub fn unsupported_version_response(offered: Option<&str>) -> String {
    format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\nX-Jumar-Error: unsupported protocol version {:?}\r\n\r\n",
        offered
    )
}

/// 400/403 when no route was accepted; `rejected` carries the per-route
/// "edge:reason" entries echoed in X-Jumar-Rejected.
pub fn rejected_response(code: &str, rejected: &[String]) -> String {
    let mut resp = format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n");
    if !rejected.is_empty() {
        resp.push_str(&format!("X-Jumar-Rejected: {}\r\n", rejected.join(", ")));
    }
    resp.push_str("\r\n");
    resp
}

/// 101 Switching Protocols: echoes the negotiated version and the
/// per-route results so the client can verify them.
pub fn switching_protocols_response(
    protocol: &str,
    accepted: &[String],
    rejected: &[String],
) -> String {
    let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\n");
    resp.push_str(&format!("Upgrade: {protocol}\r\nConnection: Upgrade\r\n"));
    resp.push_str(&format!("X-Jumar-Accepted: {}\r\n", accepted.join(", ")));
    if !rejected.is_empty() {
        resp.push_str(&format!("X-Jumar-Rejected: {}\r\n", rejected.join(", ")));
    }
    resp.push_str("\r\n");
    resp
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
    fn header_all_collects_every_value_in_order() {
        let headers = vec![
            h("X-Jumar-Route", "a.example.com"),
            h("Host", "ctrl.example.com"),
            h("x-jumar-route", "b.example.com"),
        ];
        assert_eq!(
            header_all(&headers, "X-JUMAR-ROUTE"),
            vec!["a.example.com", "b.example.com"]
        );
        assert_eq!(header_all(&headers, "missing"), Vec::<&str>::new());
    }

    #[test]
    fn unsupported_version_response_echoes_the_offered_value() {
        // #82/C4: byte-identical to the inline format it replaced.
        assert_eq!(
            unsupported_version_response(Some("jumar-control-v9")),
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\nX-Jumar-Error: unsupported protocol version Some(\"jumar-control-v9\")\r\n\r\n"
        );
        assert!(unsupported_version_response(None).contains("None"));
    }

    #[test]
    fn rejected_response_omits_empty_rejected_header() {
        assert_eq!(
            rejected_response("400 Bad Request", &[]),
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let rejected = vec!["evil.example.com:443:not_authorized".to_string()];
        assert_eq!(
            rejected_response("403 Forbidden", &rejected),
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-Jumar-Rejected: evil.example.com:443:not_authorized\r\n\r\n"
        );
    }

    #[test]
    fn switching_protocols_response_carries_version_and_route_results() {
        let accepted = vec!["toolb.example.com:443".to_string()];
        let rejected = vec!["evil.example.com:443:not_authorized".to_string()];
        assert_eq!(
            switching_protocols_response("jumar-control-v3", &accepted, &rejected),
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: jumar-control-v3\r\nConnection: Upgrade\r\nX-Jumar-Accepted: toolb.example.com:443\r\nX-Jumar-Rejected: evil.example.com:443:not_authorized\r\n\r\n"
        );
        // No rejected routes -> no X-Jumar-Rejected header at all.
        let resp = switching_protocols_response("jumar-control-v3", &accepted, &[]);
        assert!(!resp.contains("X-Jumar-Rejected"), "{resp}");
    }
}
