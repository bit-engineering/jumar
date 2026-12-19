//! Backend piping: one inbound request stream read from the tunnel, then
//! raw HTTP piped to the local backend — with the opt-in PROXY protocol
//! v1 line carrying the visitor address.

use jumar_common::logging::warn;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use jumar_common::{normalize_hostname, read_frame, ProxyMode, RouteConfig, StreamHello};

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
        warn!(
            "request for {:?}: no local route, dropping stream",
            hello.hostname
        );
        return;
    };
    // #22: bound the backend connect so a dead backend cannot hold the
    // stream (and the visitor) indefinitely.
    match tokio::time::timeout(connect_timeout, TcpStream::connect(&route.backend)).await {
        Ok(Ok(mut backend_stream)) => {
            if !route.proxy_protocol.is_off() {
                if let Err(e) = write_proxy_header(
                    &mut backend_stream,
                    route.proxy_protocol,
                    &hello.peer,
                    &server_peer,
                )
                .await
                {
                    warn!(
                        "request for {:?}: cannot write PROXY header: {e}",
                        hello.hostname
                    );
                    return;
                }
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend_stream).await;
        }
        Ok(Err(e)) => warn!(
            "request for {:?}: cannot reach backend {}: {e}",
            hello.hostname, route.backend
        ),
        Err(_) => warn!(
            "request for {:?}: backend {} connect timed out after {connect_timeout:?}",
            hello.hostname, route.backend
        ),
    }
}

/// Write the PROXY protocol header for `mode` to the backend before piping.
async fn write_proxy_header(
    backend: &mut TcpStream,
    mode: ProxyMode,
    visitor: &str,
    server_peer: &str,
) -> std::io::Result<()> {
    let bytes = match mode {
        ProxyMode::Off => return Ok(()),
        ProxyMode::V1 => proxy_line_v1(visitor, server_peer)?.into_bytes(),
        ProxyMode::V2 => proxy_header_v2(visitor, server_peer, false)?,
        ProxyMode::V2Ssl => proxy_header_v2(visitor, server_peer, true)?,
    };
    backend.write_all(&bytes).await
}

/// Build a PROXY protocol v1 line:
/// `PROXY TCP4|TCP6 <src-ip> <dst-ip> <src-port> <dst-port>\r\n`.
/// Source = visitor (from the stream frame, server-authoritative), dest =
/// the edge address as connected by this client. The PROXY spec requires
/// both addresses in one line to share a family; on mismatch a same-family
/// placeholder destination is used (#16) — receivers care about the source.
fn proxy_line_v1(visitor: &str, server_peer: &str) -> std::io::Result<String> {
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

/// PROXY protocol v2 signature (\r\n\r\n\0\r\nQUIT\n).
const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Build a PROXY protocol v2 binary header (#52): signature, ver/cmd (0x21),
/// family+protocol (0x11 TCP4 / 0x21 TCP6), length, src/dst addresses and
/// ports, and — for v2-ssl — the PP2_TYPE_SSL TLV with the PP2_CLIENT_SSL
/// bit set ("visitor→edge was TLS, edge→backend is plaintext", accurate for
/// all current HTTPS routes). The family-mismatch placeholder (#16) and
/// unparseable-destination handling (#32) carry over from v1: the
/// destination becomes the same-family zero address.
fn proxy_header_v2(visitor: &str, server_peer: &str, ssl: bool) -> std::io::Result<Vec<u8>> {
    let (src_ip, src_port) = split_host_port(visitor);
    let (dst_ip, dst_port) = split_host_port(server_peer);
    if src_ip.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty visitor address",
        ));
    }
    // The visitor address is server-authoritative (a real SocketAddr), so
    // it must parse — a binary header cannot carry a garbage string.
    let src = src_ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unparseable visitor address {src_ip:?}"),
            )
        })?
        .to_canonical();
    let dst = dst_ip
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|a| a.to_canonical());
    let sport = src_port.parse::<u16>().unwrap_or(0);
    let dport = dst_port.parse::<u16>().unwrap_or(0);

    // Address block per family; mismatched/missing destination → zero
    // address of the source family (placeholder, as in v1).
    let (fam, mut block) = match (src, dst) {
        (std::net::IpAddr::V4(s), Some(std::net::IpAddr::V4(d))) => (0x11u8, {
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }),
        (std::net::IpAddr::V4(s), _) => (0x11, {
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&[0, 0, 0, 0]);
            b
        }),
        (std::net::IpAddr::V6(s), Some(std::net::IpAddr::V6(d))) => (0x21, {
            let mut b = Vec::with_capacity(36);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }),
        (std::net::IpAddr::V6(s), _) => (0x21, {
            let mut b = Vec::with_capacity(36);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&[0u8; 16]);
            b
        }),
    };
    block.extend_from_slice(&sport.to_be_bytes());
    block.extend_from_slice(&dport.to_be_bytes());

    if ssl {
        // PP2_TYPE_SSL (0x20), length 5: client bitfield = PP2_CLIENT_SSL
        // (0x01), verify = 0.
        block.extend_from_slice(&[0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);
    }

    let mut out = Vec::with_capacity(16 + block.len());
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY command
    out.push(fam);
    out.extend_from_slice(&(block.len() as u16).to_be_bytes());
    out.extend_from_slice(&block);
    Ok(out)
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
            proxy_line_v1("203.0.113.7:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_ipv6_both() {
        assert_eq!(
            proxy_line_v1("[2001:db8::7]:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP6 2001:db8::7 2001:db8::10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_family_mismatch_uses_placeholder() {
        // IPv4 visitor, IPv6 edge uplink -> TCP4 with placeholder dst (#16).
        assert_eq!(
            proxy_line_v1("203.0.113.7:51234", "[2001:db8::10]:443").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 443\r\n"
        );
        // IPv6 visitor, IPv4 edge uplink -> TCP6 with placeholder dst.
        assert_eq!(
            proxy_line_v1("[2001:db8::7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_canonicalizes_mapped_addresses() {
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d (#16).
        assert_eq!(
            proxy_line_v1("[::ffff:203.0.113.7]:51234", "192.0.2.10:443").unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_rejects_empty_visitor() {
        assert!(proxy_line_v1("", "192.0.2.10:443").is_err());
    }

    #[test]
    fn proxy_line_empty_or_garbage_destination_uses_placeholder() {
        // #32: peer_addr() failed -> empty server_peer; must not emit a
        // malformed line with an empty destination address.
        assert_eq!(
            proxy_line_v1("203.0.113.7:51234", "").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line_v1("203.0.113.7:51234", "garbage").unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 0\r\n"
        );
        assert_eq!(
            proxy_line_v1("[2001:db8::7]:51234", "").unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 0\r\n"
        );
    }

    #[test]
    fn proxy_v2_ipv4_exact_bytes() {
        let h = proxy_header_v2("203.0.113.7:51234", "192.0.2.10:443", false).unwrap();
        let mut want = V2_SIGNATURE.to_vec();
        want.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C]); // ver/cmd, TCP4, len 12
        want.extend_from_slice(&[203, 0, 113, 7]); // src
        want.extend_from_slice(&[192, 0, 2, 10]); // dst
        want.extend_from_slice(&51234u16.to_be_bytes()); // sport
        want.extend_from_slice(&443u16.to_be_bytes()); // dport
        assert_eq!(h, want);
    }

    #[test]
    fn proxy_v2_ipv6_exact_bytes() {
        let h = proxy_header_v2("[2001:db8::7]:51234", "[2001:db8::10]:443", false).unwrap();
        assert_eq!(&h[12..16], &[0x21, 0x21, 0x00, 0x24]); // ver/cmd, TCP6, len 36
        assert_eq!(
            &h[16..32],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]
        );
        assert_eq!(
            &h[32..48],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]
        );
        assert_eq!(&h[48..50], &51234u16.to_be_bytes());
        assert_eq!(&h[50..52], &443u16.to_be_bytes());
        assert_eq!(h.len(), 52);
    }

    #[test]
    fn proxy_v2_family_mismatch_and_garbage_destination_use_placeholder() {
        // #16/#32 carry over: v4 visitor + v6 edge → TCP4 with 0.0.0.0 dst.
        let h = proxy_header_v2("203.0.113.7:51234", "[2001:db8::10]:443", false).unwrap();
        assert_eq!(&h[13], &0x11);
        assert_eq!(&h[20..24], &[0, 0, 0, 0]);
        // v6 visitor + unparseable edge → TCP6 with :: dst.
        let h = proxy_header_v2("[2001:db8::7]:51234", "garbage", false).unwrap();
        assert_eq!(&h[13], &0x21);
        assert_eq!(&h[32..48], &[0u8; 16]);
    }

    #[test]
    fn proxy_v2_ssl_appends_client_ssl_tlv() {
        let plain = proxy_header_v2("203.0.113.7:51234", "192.0.2.10:443", false).unwrap();
        let ssl = proxy_header_v2("203.0.113.7:51234", "192.0.2.10:443", true).unwrap();
        // Length field grows by the 8-byte TLV; the TLV itself is
        // type 0x20, len 5, client bitfield PP2_CLIENT_SSL (0x01), verify 0.
        assert_eq!(&ssl[14..16], &20u16.to_be_bytes());
        assert_eq!(
            &ssl[plain.len()..],
            &[0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]
        );
        // Everything except the length field (which grows by the TLV) is
        // identical to the plain header.
        assert_eq!(&ssl[..14], &plain[..14]);
        assert_eq!(&ssl[16..plain.len()], &plain[16..]);
    }

    #[test]
    fn proxy_v2_canonicalizes_mapped_and_rejects_bad_visitor() {
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d (#16).
        let h = proxy_header_v2("[::ffff:203.0.113.7]:51234", "192.0.2.10:443", false).unwrap();
        assert_eq!(&h[13], &0x11, "mapped visitor must encode as TCP4");
        assert_eq!(&h[16..20], &[203, 0, 113, 7]);
        assert!(proxy_header_v2("", "192.0.2.10:443", false).is_err());
        assert!(proxy_header_v2("not-an-ip:1", "192.0.2.10:443", false).is_err());
    }
}
