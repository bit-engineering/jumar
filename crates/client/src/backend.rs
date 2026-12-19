//! Backend piping: one inbound request stream read from the tunnel, then
//! raw HTTP piped to the local backend — with the opt-in PROXY protocol
//! v1 line carrying the visitor address.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use jumar_common::{normalize_hostname, read_frame, RouteConfig, StreamHello};

/// One inbound request stream: read the StreamHello frame, then pipe raw
/// HTTP between the stream and the local backend. If the route opted in,
/// prepend a PROXY protocol v1 line carrying the visitor address.
pub async fn handle_request(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    routes: Arc<Vec<RouteConfig>>,
    server_peer: String,
    connect_timeout: Duration,
) {
    let hello: StreamHello = match read_frame(&mut stream).await {
        Ok(h) => h,
        Err(_) => return,
    };
    let route = routes
        .iter()
        .find(|r| normalize_hostname(&r.hostname) == normalize_hostname(&hello.hostname))
        .cloned();
    let Some(route) = route else {
        eprintln!(
            "request for {:?}: no local route, dropping stream",
            hello.hostname
        );
        return;
    };
    // #22: bound the backend connect so a dead backend cannot hold the
    // stream (and the visitor) indefinitely.
    match tokio::time::timeout(connect_timeout, TcpStream::connect(&route.backend)).await {
        Ok(Ok(mut backend_stream)) => {
            if route.proxy_protocol {
                if let Err(e) =
                    write_proxy_line(&mut backend_stream, &hello.peer, &server_peer).await
                {
                    eprintln!(
                        "request for {:?}: cannot write PROXY line: {e}",
                        hello.hostname
                    );
                    return;
                }
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend_stream).await;
        }
        Ok(Err(e)) => eprintln!(
            "request for {:?}: cannot reach backend {}: {e}",
            hello.hostname, route.backend
        ),
        Err(_) => eprintln!(
            "request for {:?}: backend {} connect timed out after {connect_timeout:?}",
            hello.hostname, route.backend
        ),
    }
}

/// Write a PROXY protocol v1 line to the backend before piping.
async fn write_proxy_line(
    backend: &mut TcpStream,
    visitor: &str,
    server_peer: &str,
) -> std::io::Result<()> {
    let line = proxy_line(visitor, server_peer)?;
    backend.write_all(line.as_bytes()).await
}

/// Build a PROXY protocol v1 line:
/// `PROXY TCP4|TCP6 <src-ip> <dst-ip> <src-port> <dst-port>\r\n`.
/// Source = visitor (from the stream frame, server-authoritative), dest =
/// the edge address as connected by this client. The PROXY spec requires
/// both addresses in one line to share a family; on mismatch a same-family
/// placeholder destination is used (#16) — receivers care about the source.
fn proxy_line(visitor: &str, server_peer: &str) -> std::io::Result<String> {
    let (src_ip, src_port) = split_host_port(visitor);
    let (dst_ip, dst_port) = split_host_port(server_peer);
    if src_ip.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty visitor address",
        ));
    }
    // Canonicalize (::ffff:a.b.c.d → a.b.c.d) so family detection and the
    // emitted line never use mapped forms (#16).
    let src_ip = canonical_ip(&src_ip);
    let src_v6 = src_ip.contains(':');
    // #32: parse the destination; an empty or unparseable one (e.g.
    // peer_addr() failed) is treated like a family mismatch and gets the
    // same-family placeholder instead of producing a malformed line.
    let dst = dst_ip
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|a| a.to_canonical());
    let (family, dst_ip) = match (src_v6, dst) {
        (false, Some(std::net::IpAddr::V4(d))) => ("TCP4", d.to_string()),
        (true, Some(std::net::IpAddr::V6(d))) => ("TCP6", d.to_string()),
        (false, _) => ("TCP4", "0.0.0.0".to_string()),
        (true, _) => ("TCP6", "::".to_string()),
    };
    Ok(format!(
        "PROXY {family} {src_ip} {dst_ip} {src_port} {dst_port}\r\n"
    ))
}

/// Parse and canonicalize an IP string; unparseable input passes through.
fn canonical_ip(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) => addr.to_canonical().to_string(),
        Err(_) => ip.to_string(),
    }
}

/// Split "ip:port" (IPv6 bracketed) into (ip, port); missing port → 0.
fn split_host_port(addr: &str) -> (String, String) {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip, port)) = rest.split_once("]:") {
            return (ip.to_string(), port.to_string());
        }
    }
    match addr.rsplit_once(':') {
        Some((ip, port)) => (ip.to_string(), port.to_string()),
        None => (addr.to_string(), "0".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_line_ipv4_both() {
        assert_eq!(
            proxy_line("203.0.113.7:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_ipv6_both() {
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP6 2001:db8::7 2001:db8::10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_family_mismatch_uses_placeholder() {
        // IPv4 visitor, IPv6 edge uplink -> TCP4 with placeholder dst (#16).
        assert_eq!(
            proxy_line("203.0.113.7:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 443\r\n"
        );
        // IPv6 visitor, IPv4 edge uplink -> TCP6 with placeholder dst.
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_canonicalizes_mapped_addresses() {
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d (#16).
        assert_eq!(
            proxy_line("[::ffff:203.0.113.7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_rejects_empty_visitor() {
        assert!(proxy_line("", "192.0.2.10:443").is_err());
    }

    #[test]
    fn proxy_line_empty_or_garbage_destination_uses_placeholder() {
        // #32: peer_addr() failed -> empty server_peer; must not emit a
        // malformed line with an empty destination address.
        assert_eq!(
            proxy_line("203.0.113.7:51234", "").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line("203.0.113.7:51234", "garbage").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line("[2001:db8::7]:51234", "").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 0\r\n"
        );
    }
}
