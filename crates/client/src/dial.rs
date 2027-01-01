//! Cancellable TCP dialing for both client dial paths (control
//! connection and backend streams).
//!
//! `TcpStream::connect(&str)` resolves hostnames through Tokio's
//! blocking pool: dropping the future (timeout, shutdown) stops
//! waiting but the lookup keeps running, and enough blackholed
//! lookups exhaust the growable pool. Here a literal IP connects
//! directly and a hostname resolves through a shared async resolver
//! (hickory) whose lookup future is genuinely cancellable — dropping
//! it abandons the in-flight query. Resolution (including the
//! one-time resolver construction) and connect share ONE absolute
//! deadline, so a blackholed DNS path cannot stretch a dial past its
//! budget.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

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

/// How long a failed resolver construction is negatively cached
/// before the next dial retries it: short enough that a transient
/// boot-time failure (resolv.conf not yet present) recovers quickly,
/// long enough that a per-stream retry storm cannot amplify stalled
/// config I/O up to the inbound stream rate.
const RESOLVER_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

/// The shared resolver, built once from the system configuration
/// (resolv.conf plus the hosts file, so `localhost` and friends keep
/// working). Cloning the resolver is cheap (Arc inside).
static RESOLVER: ResolverCell<TokioResolver> = ResolverCell::new();

/// Build the resolver from the system configuration. Runs on the
/// blocking pool: reading the configuration is synchronous fs and
/// must not park an async worker.
fn build_resolver() -> Result<TokioResolver, DialTcpError> {
    TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .map_err(|e| DialTcpError::ResolverUnavailable(Box::new(e)))
}

/// A single-flight, cancellation-safe cache for the one-time
/// resolver construction.
///
/// The in-flight build's `JoinHandle` lives INSIDE the mutex state,
/// and waiters await it through a mutable borrow. A waiter cancelled
/// while waiting (dial deadline, reset-abort, identity shutdown)
/// drops the guard but leaves the handle stored: the build is neither
/// detached nor duplicated, so repeated cancelled dials cannot
/// strand `spawn_blocking` work and exhaust the blocking pool — the
/// failure mode a plain `get_or_try_init` has, because dropping its
/// init future detaches the blocking build and leaves the cell empty
/// for the next dial to rebuild. Concurrent waiters serialize on the
/// mutex, which is fine: they all want this same result. A failure
/// is negatively cached for [`RESOLVER_NEGATIVE_CACHE_TTL`] and then
/// retried, so recovery stays possible.
struct ResolverCell<T> {
    state: tokio::sync::Mutex<ResolverState<T>>,
    negative_cache_ttl: Duration,
}

struct ResolverState<T> {
    value: Option<T>,
    build: Option<tokio::task::JoinHandle<Result<T, DialTcpError>>>,
    failed_at: Option<Instant>,
    last_error: Option<String>,
}

impl<T: Clone + Send + 'static> ResolverCell<T> {
    const fn new() -> Self {
        Self {
            state: tokio::sync::Mutex::const_new(ResolverState {
                value: None,
                build: None,
                failed_at: None,
                last_error: None,
            }),
            negative_cache_ttl: RESOLVER_NEGATIVE_CACHE_TTL,
        }
    }

    #[cfg(test)]
    fn with_negative_cache_ttl(negative_cache_ttl: Duration) -> Self {
        Self {
            state: tokio::sync::Mutex::const_new(ResolverState {
                value: None,
                build: None,
                failed_at: None,
                last_error: None,
            }),
            negative_cache_ttl,
        }
    }

    /// Get the cached value, starting the single-flight build on
    /// first use. `build` runs only when no build is in flight and
    /// no fresh failure is cached; otherwise it is dropped unused.
    async fn get(
        &self,
        build: impl FnOnce() -> Result<T, DialTcpError> + Send + 'static,
    ) -> Result<T, DialTcpError> {
        let mut state = self.state.lock().await;
        if let Some(value) = &state.value {
            return Ok(value.clone());
        }
        if let Some(at) = state.failed_at {
            if at.elapsed() < self.negative_cache_ttl {
                let error = state.last_error.as_deref().unwrap_or("unknown error");
                return Err(DialTcpError::ResolverUnavailable(
                    std::io::Error::other(format!(
                        "resolver construction failed recently: {error}"
                    ))
                    .into(),
                ));
            }
        }
        if state.build.is_none() {
            // No await between the check and the store: a cancelled
            // waiter can neither strand nor duplicate the build —
            // the handle stays in the state either way.
            state.build = Some(tokio::task::spawn_blocking(build));
        }
        // Await the in-flight build through the stored handle. The
        // guard is held across the await, serializing concurrent
        // waiters behind the one result they all want; a cancelled
        // waiter drops the guard and leaves the handle stored.
        let handle = state.build.as_mut().expect("build just ensured");
        let result = handle.await;
        state.build = None;
        match result {
            Ok(Ok(value)) => {
                state.failed_at = None;
                state.last_error = None;
                state.value = Some(value.clone());
                Ok(value)
            }
            Ok(Err(e)) => {
                state.failed_at = Some(Instant::now());
                state.last_error = Some(e.to_string());
                Err(e)
            }
            Err(join_error) => {
                let e = DialTcpError::ResolverUnavailable(Box::new(join_error));
                state.failed_at = Some(Instant::now());
                state.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }
}

/// The shared resolver, cloning the cached instance (cheap: Arc
/// inside).
async fn resolver() -> Result<TokioResolver, DialTcpError> {
    RESOLVER.get(build_resolver).await
}

/// One TCP dial under a single absolute deadline. Literal IPs skip
/// resolution entirely; hostnames resolve inside the same deadline
/// and the resulting addresses are tried in resolver order until one
/// connects.
pub async fn dial_tcp(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, DialTcpError> {
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            // Resolver ACQUISITION is inside the deadline too: the
            // one-time construction reads system config on the
            // blocking pool, and stalled config I/O must not stretch
            // a dial past its budget. A cancelled waiter leaves the
            // in-flight build stored (see ResolverCell), so timing
            // out here never strands blocking work.
            let resolved = tokio::time::timeout_at(deadline, async {
                let resolver = resolver().await?;
                resolver
                    .lookup_ip(host)
                    .await
                    .map(|ips| ips.iter().collect::<Vec<IpAddr>>())
                    .map_err(|e| DialTcpError::Resolve {
                        host: host.to_string(),
                        source: Box::new(e),
                    })
            })
            .await;
            match resolved {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(e)) => return Err(e),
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

/// Strip IPv6 brackets STRICTLY. A host starting with '[' must end
/// with ']' immediately before the port delimiter, enclosing a valid
/// IPv6 literal; any other bracket use (unmatched, trailing junk,
/// brackets around a hostname) is malformed. Shared by config
/// validation and dial time so a malformed address fails at startup
/// with a clear error instead of failing at resolution.
pub(crate) fn strip_brackets(host: &str) -> Option<&str> {
    if let Some(rest) = host.strip_prefix('[') {
        let inner = rest.strip_suffix(']')?;
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        Some(inner)
    } else if host.contains('[') || host.contains(']') {
        None
    } else {
        Some(host)
    }
}

/// Split a config-validated `host:port` backend address into
/// (host, port); brackets around an IPv6 literal are stripped
/// strictly (see [`strip_brackets`]). The port rule is the shared
/// strict one (`parse_port_strict`), same as the client config
/// validation. Returns None for malformed input — unreachable after
/// startup validation, kept honest anyway.
pub fn split_backend(addr: &str) -> Option<(&str, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let host = strip_brackets(host)?;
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
        // Strict brackets: unmatched, trailing junk, and brackets
        // around a hostname are malformed — rejected at validation,
        // not at resolution.
        assert_eq!(split_backend("[::1:3000"), None, "unmatched bracket");
        assert_eq!(split_backend("[::1]junk:3000"), None, "trailing junk");
        assert_eq!(
            split_backend("[example.com]:3000"),
            None,
            "bracketed hostname"
        );
        assert_eq!(split_backend("ho[st]:3000"), None, "stray bracket");
        assert_eq!(split_backend("[::1]:8080"), Some(("::1", 8080)));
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
    async fn failed_build_is_negatively_cached_then_retried() {
        // a transient construction failure (boot before resolv.conf
        // exists) is reported once, negatively cached briefly — no
        // per-stream retry storm — and retried after the TTL so
        // recovery stays possible; only the success is cached.
        let cell = ResolverCell::with_negative_cache_ttl(Duration::from_millis(50));
        let first = cell
            .get(|| Err(DialTcpError::ResolverUnavailable("boom".into())))
            .await;
        assert!(matches!(first, Err(DialTcpError::ResolverUnavailable(_))));
        // within the TTL: no new build, the cached failure returns
        let second = cell
            .get(|| -> Result<usize, DialTcpError> {
                panic!("must not rebuild within the negative-cache TTL")
            })
            .await;
        assert!(matches!(second, Err(DialTcpError::ResolverUnavailable(_))));
        // after the TTL: the build is retried and the success cached
        tokio::time::sleep(Duration::from_millis(60)).await;
        let third = cell.get(|| Ok(42usize)).await;
        assert_eq!(third.ok(), Some(42));
        let fourth = cell
            .get(|| -> Result<usize, DialTcpError> { panic!("the success is cached") })
            .await;
        assert_eq!(fourth.ok(), Some(42));
    }

    #[tokio::test]
    async fn cancelled_waiter_leaves_the_build_stored() {
        // regression: with get_or_try_init a cancelled waiter
        // detached the spawn_blocking build and left the cell empty,
        // so the next dial started a REPLACEMENT build while the
        // previous one kept running — repeated cancelled dials could
        // strand blocking work and exhaust the pool. The handle now
        // stays in the state: the next waiter awaits the SAME build.
        let cell = ResolverCell::with_negative_cache_ttl(Duration::ZERO);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // first waiter: the build blocks until released, then succeeds
        let first = tokio::time::timeout(
            Duration::from_millis(100),
            cell.get(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(42usize)
            }),
        );
        assert!(first.await.is_err(), "the first waiter times out mid-build");
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the build started");
        // second waiter: must await the STORED build, not start a new one
        let second = cell.get(|| -> Result<usize, DialTcpError> {
            panic!("a replacement build must not start while one is in flight")
        });
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            release_tx.send(()).unwrap();
        });
        let value = second.await.expect("the stored build completes");
        assert_eq!(value, 42);
        releaser.await.unwrap();
        assert!(started_rx.try_recv().is_err(), "exactly one build ran");
        // the success is cached
        let cached = cell
            .get(|| -> Result<usize, DialTcpError> { panic!("the success is cached") })
            .await;
        assert_eq!(cached.ok(), Some(42));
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
