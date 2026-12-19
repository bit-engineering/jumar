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
pub const RESP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
pub const RESP_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Branded 404 page for unknown hostnames (#46). Static and tiny: it is
/// served to every scanner that points a hostname at the edge, so it
/// carries no version information and echoes no request data (the old
/// text/plain body interpolated the Host header, which would be XSS in
/// HTML). Kept ASCII-only; contains the substring "no route" because
/// e2e tests match on it.
pub const NOT_FOUND_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 &mdash; no route</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0}
main{max-width:34rem;padding:2rem;text-align:center}
h1{font-size:1.4rem;margin:0 0 1rem;font-weight:600}
p{color:#94a3b8;line-height:1.6;margin:.5rem 0}
a{color:#7dd3fc;text-decoration:none}
a:hover{text-decoration:underline}
</style>
</head>
<body>
<main>
<h1>404 &mdash; no route for this hostname</h1>
<p>This server runs <a href="https://github.com/bit-engineering/jumar">jumar</a>, a self-hosted reverse tunnel.</p>
<p>No client has registered a route for the hostname you requested. If you expected a service here, the tunnel client may be offline or the route was never configured.</p>
</main>
</body>
</html>
"#;

/// 404 with the branded page (#46). Content-Length is computed from the
/// static body; no per-request formatting, no request data echoed.
pub async fn respond_not_found(tls: &mut tokio_rustls::server::TlsStream<TcpStream>) {
    let body = NOT_FOUND_PAGE;
    let _ = tls
        .write_all(
            format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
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
    fn not_found_page_respects_46_constraints() {
        // #46: branded page with project link, no version info, no request
        // data echo, ASCII-only source, keeps the "no route" substring the
        // e2e tests match on.
        assert!(NOT_FOUND_PAGE.contains("https://github.com/bit-engineering/jumar"));
        assert!(NOT_FOUND_PAGE.contains("no route"));
        assert!(NOT_FOUND_PAGE.is_ascii());
        // No version string: the workspace version must not appear.
        assert!(!NOT_FOUND_PAGE.contains(env!("CARGO_PKG_VERSION")));
        // No request-data echo: no format placeholders left in the page.
        assert!(!NOT_FOUND_PAGE.contains("{host}"));
    }
}
