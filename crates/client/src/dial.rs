//! Cancellable TCP dialing for both client dial paths (control
//! connection and backend streams).
//!
//! `TcpStream::connect(&str)` resolves hostnames through Tokio's
//! blocking pool: dropping the future (timeout, shutdown) stops
//! waiting but the lookup keeps running, and enough blackholed
//! lookups exhaust the growable pool. Here a literal IP connects
//! directly and a hostname resolves through a shared async resolver
//! (hickory) whose lookup future is genuinely cancellable — dropping
//! it abandons the in-flight query. Resolution and connect share ONE
//! absolute deadline, so a blackholed DNS path cannot stretch a dial
//! past its budget.

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

use hickory_resolver::TokioResolver;
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Why a TCP dial failed.
#[derive(Debug, thiserror::Error)]
pub enum DialTcpError {
    /// The system resolver configuration (/etc/resolv.conf) could not
    /// be loaded. Fails honestly instead of silently falling back to
    /// a public resolver.
    #[error("DNS resolver unavailable")]
    ResolverUnavailable(#[source] jumar_common::BoxError),
    /// The hostname did not resolve.
    #[error("cannot resolve {host}")]
    Resolve {
        host: String,
        #[source]
        source: jumar_common::BoxError,
    },
    /// The lookup exhausted the dial deadline.
    #[error("DNS lookup for {host} timed out")]
    ResolveTimeout { host: String },
    /// Every resolved address refused the connection.
    #[error("tcp connect failed")]
    Connect(#[source] std::io::Error),
    /// The connect exhausted the dial deadline.
    #[error("tcp connect timed out")]
    ConnectTimeout,
}

/// The shared resolver, built once from the system configuration
/// (resolv.conf plus the hosts file, so `localhost` and friends keep
/// working). Cloning the resolver is cheap (Arc inside); the
/// OnceLock also caches a load failure so every dial reports the
/// same honest error.
fn resolver() -> Result<&'static TokioResolver, DialTcpError> {
    static RESOLVER: OnceLock<Result<TokioResolver, String>> = OnceLock::new();
    match RESOLVER.get_or_init(|| {
        TokioResolver::builder_tokio()
            .and_then(|builder| builder.build())
            .map_err(|e| e.to_string())
    }) {
        Ok(resolver) => Ok(resolver),
        Err(e) => Err(DialTcpError::ResolverUnavailable(e.clone().into())),
    }
}

/// One TCP dial under a single absolute deadline. Literal IPs skip
/// resolution entirely; hostnames resolve inside the same deadline
/// and the resulting addresses are tried in resolver order until one
/// connects.
pub async fn dial_tcp(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, DialTcpError> {
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let lookup = resolver()?.lookup_ip(host);
            match tokio::time::timeout_at(deadline, lookup).await {
                Ok(Ok(ips)) => ips.iter().collect(),
                Ok(Err(e)) => {
                    return Err(DialTcpError::Resolve {
                        host: host.to_string(),
                        source: Box::new(e),
                    })
                }
                Err(_) => {
                    return Err(DialTcpError::ResolveTimeout {
                        host: host.to_string(),
                    })
                }
            }
        }
    };
    let mut last_err = None;
    for ip in addrs {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => return Err(DialTcpError::ConnectTimeout),
        }
    }
    Err(DialTcpError::Connect(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no addresses resolved",
        )
    })))
}

/// Split a config-validated `host:port` backend address into
/// (host, port); brackets around an IPv6 literal are stripped. The
/// port rule is the shared strict one (`parse_port_strict`), same as
/// the client config validation. Returns None for malformed input —
/// unreachable after startup validation, kept honest anyway.
pub fn split_backend(addr: &str) -> Option<(&str, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    let port = jumar_common::parse_port_strict(port).ok()?;
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_backend_parses_validated_forms() {
        assert_eq!(split_backend("127.0.0.1:3000"), Some(("127.0.0.1", 3000)));
        assert_eq!(split_backend("example.com:443"), Some(("example.com", 443)));
        assert_eq!(split_backend("[::1]:8080"), Some(("::1", 8080)));
        // malformed — rejected at config load, None here:
        assert_eq!(split_backend("host"), None);
        assert_eq!(split_backend(":80"), None);
        assert_eq!(split_backend("host:"), None);
        assert_eq!(split_backend("host:0"), None);
        assert_eq!(split_backend("host:+80"), None);
        assert_eq!(split_backend("host:70000"), None);
    }

    #[tokio::test]
    async fn literal_ip_dials_without_resolution() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let stream = dial_tcp("127.0.0.1", port, deadline)
            .await
            .expect("literal IP dial succeeds");
        drop(stream);
        // a closed port refuses: Connect, not a resolution error.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let err = dial_tcp("127.0.0.1", 1, deadline)
            .await
            .expect_err("port 1 refuses");
        assert!(
            matches!(err, DialTcpError::Connect(_)),
            "a refused literal-IP dial is a connect error, got {err}"
        );
    }

    #[tokio::test]
    async fn unresolvable_hostname_never_reaches_tcp() {
        // A hostname hickory rejects locally (invalid name syntax) —
        // no network involved. When the system resolver configuration
        // is missing the dial fails even earlier, which is equally
        // correct: the property under test is that a bad hostname
        // surfaces an error instead of reaching TCP connect.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let err = dial_tcp("not a valid hostname", 80, deadline)
            .await
            .expect_err("invalid hostname must not dial");
        assert!(
            matches!(
                err,
                DialTcpError::Resolve { .. } | DialTcpError::ResolverUnavailable(_)
            ),
            "got {err}"
        );
    }
}
