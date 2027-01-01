//! Backend piping: one inbound stream read from the tunnel, then raw bytes
//! piped to the local backend — with the opt-in PROXY protocol header
//! carrying the visitor address.
//!
//! Protocol v4 (PROTOCOL.md §6): every stream opens with a protobuf StreamOpenV4
//! frame (u32 LE length + payload) carrying edge-side facts. The route
//! identity is the (port, optional hostname) key — the client maps
//! it to its configured backend locally; the backend address never leaves
//! the client.

use jumar_common::logging::{error_chain, info, warn, LogTokens};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::{ProxyMode, RouteConfig};
use jumar_common::control::proto::StreamOpenV4;
use jumar_common::{format_edge, RouteKey};

/// stream-open frames are tiny (a real one is well under 200
/// bytes); cap the payload far below the general 1 MiB
/// `MAX_FRAME_PAYLOAD` so a compromised server cannot amplify each open
/// into large transient allocations and decode CPU before any route
/// lookup or log capping happens.
const MAX_OPEN_FRAME_PAYLOAD: u32 = 4096;

/// DNS name limit (253 octets) for the server-controlled hostname —
/// checked before the value is cloned, Unicode-normalized and looked up.
const MAX_HOSTNAME_LEN: usize = 253;

/// Read the StreamOpenV4 data frame: u32 LE length + protobuf payload
/// (PROTOCOL.md §6, minimal data framing).
async fn read_open_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<StreamOpenV4> {
    let len = stream.read_u32_le().await?;
    if len > MAX_OPEN_FRAME_PAYLOAD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream-open frame too large",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    StreamOpenV4::decode(buf.as_slice())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// validate the server-controlled hostname against the DNS length
/// limit before it reaches normalization, route lookup and logging.
/// Pure; unit-tested.
fn check_hostname(hostname: &Option<String>) -> Result<(), &'static str> {
    if hostname
        .as_deref()
        .is_some_and(|h| h.len() > MAX_HOSTNAME_LEN)
    {
        return Err("oversized hostname");
    }
    Ok(())
}

/// cap for the server-controlled peer string (a real socket
/// address is ≤ ~60 chars; 128 is generous).
const MAX_PEER_LEN: usize = 128;

/// validate the server-controlled peer string before it reaches
/// the PROXY builders. Only checked when PROXY is on — otherwise the
/// peer is unused. Pure; unit-tested.
fn check_peer(peer: &str, mode: ProxyMode) -> Result<(), &'static str> {
    if mode != ProxyMode::Off && peer.len() > MAX_PEER_LEN {
        return Err("oversized peer address");
    }
    Ok(())
}

/// the open-frame read bound is its own constant, DECOUPLED from
/// the control-channel liveness knob — a malicious server that opens a
/// stream and never sends the frame must not hold a permit and task for
/// the whole (operator-configurable) liveness timeout, and a short
/// liveness setting must not cut off slow-but-legitimate opens. The
/// server writes the frame immediately after the yamux stream open, so
/// 10 s is generous for real networks.
pub const OPEN_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// One route table entry: the config route plus its backend already
/// split into (host, port) at construction, so the per-request path
/// never re-parses load-validated data. The split fails only when
/// config validation was bypassed; the failure stays as data (None)
/// rather than a panic, so the request path still drops such streams
/// honestly.
#[derive(Clone)]
pub struct RouteEntry {
    pub config: RouteConfig,
    backend: Option<(String, u16)>,
}

/// The data-plane route table: ONE exact hash lookup per stream open
/// instead of an O(routes) scan that re-normalizes (and allocates)
/// every examined route. Keys are normalized ONCE at construction
/// (config load/reload), so the per-open work is a single hash of the
/// already-normalized stream-open key. Config validation rejects
/// duplicate normalized keys, so the map cannot silently drop a route.
#[derive(Clone, Default)]
pub struct RouteTable {
    by_key: std::collections::HashMap<RouteKey, RouteEntry>,
}

impl RouteTable {
    pub fn new(routes: &[RouteConfig]) -> Self {
        let by_key = routes
            .iter()
            .map(|r| {
                (
                    r.edge.normalized(),
                    RouteEntry {
                        config: r.clone(),
                        backend: crate::dial::split_backend(&r.backend)
                            .map(|(h, p)| (h.to_string(), p)),
                    },
                )
            })
            .collect();
        Self { by_key }
    }

    pub fn get(&self, key: &RouteKey) -> Option<&RouteEntry> {
        self.by_key.get(key)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }
}

/// Per-connection data-plane parameters for [`handle_request`]:
/// one struct instead of nine arguments, so a new knob cannot be
/// forgotten at a call site and the live-reload path updates exactly
/// the fields that are live-mutable.
#[derive(Clone)]
pub struct DataPlaneConfig {
    pub routes: Arc<RouteTable>,
    /// Edge IP as connected (PROXY destination address; the destination
    /// PORT comes from each stream frame).
    pub edge_ip: Option<IpAddr>,
    pub backend_connect_timeout: Duration,
    /// Bound for reading the stream-open frame — OPEN_FRAME_TIMEOUT in
    /// production; a field so tests can use small values.
    pub open_frame_timeout: Duration,
    pub stream_idle_timeout: Duration,
    /// per-connection warning budget shared by all stream
    /// tasks of this connection.
    pub proxy_log_budget: Arc<LogTokens>,
}

/// Why a stream-open frame was dropped. Display reproduces the
/// historical log line exactly, so the handler has ONE log site for
/// every validation failure. All dynamic values are either
/// server-controlled numbers/lengths or the already-sanitized label —
/// no raw server-controlled string ever reaches the log.
#[derive(Debug)]
enum DropReason {
    InvalidPort(u32),
    Hostname {
        reason: &'static str,
        len: usize,
    },
    NoRoute {
        label: String,
    },
    Peer {
        label: String,
        reason: &'static str,
        len: usize,
    },
    /// Only reachable when config validation was bypassed (the backend
    /// split is stored in the route table; see RouteEntry).
    InvalidBackend {
        label: String,
        backend: String,
    },
}

impl std::fmt::Display for DropReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DropReason::InvalidPort(port) => {
                write!(f, "stream-open frame with invalid port {port}")
            }
            DropReason::Hostname { reason, len } => write!(
                f,
                "stream-open frame with {reason} ({len} bytes) — dropping stream"
            ),
            DropReason::NoRoute { label } => {
                write!(f, "request for {label:?}: no local route, dropping stream")
            }
            DropReason::Peer { label, reason, len } => write!(
                f,
                "request for {label:?}: {reason} ({len} bytes) — dropping stream"
            ),
            DropReason::InvalidBackend { label, backend } => {
                write!(
                    f,
                    "request for {label:?}: invalid backend address {backend:?}"
                )
            }
        }
    }
}

/// A stream-open frame that passed validation, with everything the
/// request path needs already derived.
struct ValidOpen {
    label: String,
    route: RouteConfig,
    backend_host: String,
    backend_port: u16,
}

/// The log label for a stream-open key: derived from the
/// server-controlled StreamOpenV4 (port + hostname) and only used for
/// logging — sanitized and capped here so every log site is safe (a
/// malicious server must not be able to flood or forge the client log
/// via oversized or bidi-laden hostnames).
fn open_label(key: &RouteKey) -> String {
    jumar_common::logging::sanitize_log_field(&format_edge(key), 128)
}

/// Validate the server-controlled stream-open frame and resolve its
/// route: port range, hostname length, exact-key lookup, peer string
/// cap and the pre-split backend. Every failure is a [`DropReason`]
/// whose Display reproduces the historical log line.
fn validate_open(open: &StreamOpenV4, routes: &RouteTable) -> Result<ValidOpen, DropReason> {
    if open.port == 0 || open.port > u16::MAX as u32 {
        return Err(DropReason::InvalidPort(open.port));
    }
    // the hostname is server-controlled; enforce the DNS length
    // limit before cloning/normalizing it (static reason, length only —
    // the value itself never reaches the log raw).
    if let Err(reason) = check_hostname(&open.hostname) {
        return Err(DropReason::Hostname {
            reason,
            len: open.hostname.as_deref().map_or(0, str::len),
        });
    }
    let key = RouteKey {
        port: open.port as u16,
        hostname: open.hostname.clone(),
    }
    .normalized();
    let label = open_label(&key);
    let Some(entry) = routes.get(&key).cloned() else {
        return Err(DropReason::NoRoute { label });
    };
    // the peer string is server-controlled (a StreamOpenV4 field,
    // up to ~1 MiB). Reject oversized values before they reach the PROXY
    // builders and their error paths (log flooding / Unicode forging).
    if let Err(reason) = check_peer(&open.peer, entry.config.proxy_protocol) {
        return Err(DropReason::Peer {
            label,
            reason,
            len: open.peer.len(),
        });
    }
    let Some((backend_host, backend_port)) = entry.backend else {
        return Err(DropReason::InvalidBackend {
            label,
            backend: entry.config.backend.clone(),
        });
    };
    Ok(ValidOpen {
        label,
        route: entry.config,
        backend_host,
        backend_port,
    })
}

/// One inbound stream: read the StreamOpenV4 frame, resolve the route by
/// its exact (port, optional hostname) key, dial the local backend,
/// optionally prepend a PROXY header, then pipe raw bytes.
///
/// the open-frame read is bounded (a malicious server must not pin
/// a buffer + task by declaring a length and sending nothing); `_permit`
/// is the inbound-stream semaphore permit, held for the whole stream
/// lifetime. the idle timeout bounds the pipe itself (0 disables) —
/// without it a malicious server could park the task and its backend
/// socket indefinitely. the proxy log budget is the
/// per-connection warning budget — EVERY warning in this handler is
/// gated by it, because every one is triggered by server-controlled
/// stream-open frames (a compromised server must not flood the client
/// log through any of these paths).
pub async fn handle_request<S>(
    mut stream: S,
    _permit: tokio::sync::OwnedSemaphorePermit,
    cfg: DataPlaneConfig,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ResetVisible,
{
    let DataPlaneConfig {
        routes,
        edge_ip,
        backend_connect_timeout: connect_timeout,
        open_frame_timeout,
        stream_idle_timeout: idle_timeout,
        proxy_log_budget,
    } = cfg;
    let open = match tokio::time::timeout(open_frame_timeout, read_open_frame(&mut stream)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            if proxy_log_budget.take() {
                warn!("cannot read stream-open frame: {e}");
            }
            return;
        }
        Err(_) => {
            if proxy_log_budget.take() {
                warn!(
                    "stream-open frame not received within {open_frame_timeout:?} — dropping stream"
                );
            }
            return;
        }
    };
    // every validation failure shares ONE log site; the DropReason
    // Display reproduces the historical line.
    let ValidOpen {
        label,
        route,
        backend_host,
        backend_port,
    } = match validate_open(&open, &routes) {
        Ok(valid) => valid,
        Err(reason) => {
            if proxy_log_budget.take() {
                warn!("{reason}");
            }
            return;
        }
    };
    let backend = route.backend.clone();
    let mode = route.proxy_protocol;
    // bound the backend OPEN — resolution, connect plus the PROXY
    // header write — by ONE absolute deadline: a backend that
    // accepts TCP but does not read (zero window) must not hold the
    // stream task, its inbound permit and the backend socket in
    // write_all before any idle timeout exists. Resolution goes
    // through the cancellable async resolver (dial module) inside
    // the same deadline — TcpStream::connect(&str) would leak
    // blackholed lookups onto the blocking pool.
    let open_deadline = tokio::time::Instant::now() + connect_timeout;
    // The open phase additionally races the visitor stream: when the
    // server resets the stream while the backend dial is still running
    // (the visitor went away), the task aborts immediately instead of
    // holding the stream handle, its permit and the yamux stream entry
    // until the dial deadline. Without this, anonymous visitors could
    // pile up hanging streams during a backend outage (reset each
    // stream right after the open frame) and exhaust the transport
    // stream cap, which terminates the whole control connection. A
    // half-close (visitor sent its request and closed only the send
    // side) is NOT an abort — the response path is still alive and the
    // pipe propagates the EOF to the backend. Bytes the visitor
    // already sent are stashed (bounded) and handed to the pipe
    // first, so no payload is lost.
    match open_with_reset_abort(
        &mut stream,
        open_backend(
            &backend_host,
            backend_port,
            mode,
            &open,
            edge_ip,
            open_deadline,
        ),
    )
    .await
    {
        Ok(OpenOutcome::Open(mut backend_stream, stash)) => {
            // idle timeout on the client pipe too (mirrors the
            // server's) — a malicious server must not be able to park
            // this task and its backend socket indefinitely.
            let stream = jumar_common::prefixed::PrefixedStream {
                prefix: std::io::Cursor::new(stash),
                inner: stream,
            };
            if let Err(e) = jumar_common::pipe::pipe_with_idle_timeout(
                stream,
                &mut backend_stream,
                idle_timeout,
            )
            .await
            {
                // the idle teardown is logged through the per-connection
                // budget — common stays log-free so a flood at low idle
                // settings cannot produce one line per stream.
                if let Some(t) = jumar_common::pipe::idle_timeout(&e) {
                    if proxy_log_budget.take() {
                        info!(
                            "request for {label:?}: backend pipe idle for {:?} (limit {:?}), tearing down",
                            t.silent, t.idle
                        );
                    }
                }
            }
        }
        // routine: the visitor went away while the backend was
        // opening; dropping the stream handle here frees the permit
        // and the yamux stream entry immediately.
        Ok(OpenOutcome::VisitorGone) => {}
        Err(e) => {
            if proxy_log_budget.take() {
                match e {
                    OpenError::Dial(e) => {
                        warn!(
                            "request for {label:?}: cannot reach backend {backend}: {}",
                            error_chain(&e)
                        )
                    }
                    OpenError::ProxyBuild(e) => {
                        // e is a static message (no peer content); the
                        // budget only bounds log volume.
                        warn!("request for {label:?}: cannot build PROXY header: {e}")
                    }
                    OpenError::ProxyWrite(e) => {
                        warn!("request for {label:?}: {}", error_chain(&e))
                    }
                }
            }
        }
    }
}

/// Outcome of racing the backend open against the visitor stream.
enum OpenOutcome<T> {
    /// The backend opened; the visitor bytes read meanwhile must be
    /// handed to the pipe before the stream itself.
    Open(T, Vec<u8>),
    /// The visitor stream ended (reset or close) while the backend
    /// was opening — the visitor is gone.
    VisitorGone,
}

/// Why opening the backend failed.
#[derive(Debug)]
enum OpenError {
    Dial(crate::dial::DialTcpError),
    ProxyBuild(&'static str),
    ProxyWrite(ProxyHeaderWriteError),
}

/// Dial the backend and write the PROXY header under one absolute
/// deadline. Does not touch the visitor stream — the caller races
/// this phase against visitor-stream reads.
async fn open_backend(
    host: &str,
    port: u16,
    mode: ProxyMode,
    open: &StreamOpenV4,
    edge_ip: Option<IpAddr>,
    open_deadline: tokio::time::Instant,
) -> Result<tokio::net::TcpStream, OpenError> {
    let mut backend_stream = crate::dial::dial_tcp(host, port, open_deadline)
        .await
        .map_err(OpenError::Dial)?;
    if let Some(bytes) = proxy_header_bytes(
        mode,
        &open.peer,
        edge_ip,
        open.port as u16,
        open.tls_terminated,
    )
    .map_err(OpenError::ProxyBuild)?
    {
        write_proxy_header(&mut backend_stream, &bytes, open_deadline)
            .await
            .map_err(OpenError::ProxyWrite)?;
    }
    Ok(backend_stream)
}

/// Upper bound for visitor bytes stashed while the backend opens.
/// Beyond the cap reads stay disabled and the bytes remain in the
/// transport's flow-controlled buffer (bounded by the stream receive
/// window); the pipe drains them once the open completes. Reset
/// detection switches to a periodic write probe at the cap (see
/// [`watch_visitor`]) so a reset still aborts the open promptly.
const VISITOR_STASH_CAP: usize = 64 * 1024;

/// Reset-probe interval once the visitor stash is full: reads stay
/// disabled at the cap, so reset detection switches to a periodic
/// empty-write probe. Well below the backend connect timeout, so a
/// reset still aborts the open promptly.
const STASH_FULL_PROBE_INTERVAL: Duration = Duration::from_millis(150);

/// What one read of the visitor stream during the backend open
/// yielded.
enum VisitorChunk {
    /// Payload bytes were stashed.
    Data,
    /// EOF observed (write probe writable or inconclusive): a
    /// half-close, or a reset hidden by backpressure. Reads stop —
    /// EOF is persistent and would busy-loop the read branch — but
    /// monitoring is NOT terminal: the watch switches to periodic
    /// write probes that keep reset detection alive until the phase
    /// finishes.
    HalfClosed,
    /// Reset or connection error — the visitor is gone.
    Gone,
    /// The periodic reset probe found the stream still writable (or
    /// inconclusive) — keep waiting.
    ProbePassed,
}

/// How the visitor watch is monitoring during the backend open.
#[derive(Clone, Copy)]
enum WatchMode {
    /// Reading payload into the stash (below the cap, no EOF yet).
    Reading,
    /// Reads disabled (stash full, or EOF already observed): periodic
    /// empty-write probes keep reset detection alive.
    Probing,
}

/// Race the backend-open phase against the visitor stream: abort when
/// the stream is reset, stash payload that arrives meanwhile.
/// Cancel-safe: a stream read moves buffered bytes atomically within
/// one poll and only parks a waker when nothing is readable, so
/// dropping the read future when the phase wins loses no bytes.
async fn open_with_reset_abort<S, F, T>(
    stream: &mut S,
    phase: F,
) -> Result<OpenOutcome<T>, OpenError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ResetVisible,
    F: std::future::Future<Output = Result<T, OpenError>>,
{
    tokio::pin!(phase);
    let mut stash: Vec<u8> = Vec::new();
    let mut mode = WatchMode::Reading;
    // `break` carries the outcome out of the select so no branch
    // handler moves state another branch still borrows: Some(r) is
    // the finished phase, None means the visitor stream was reset.
    let step = loop {
        tokio::select! {
            r = &mut phase => break Some(r),
            chunk = watch_visitor(stream, &mut stash, mode) => {
                match chunk {
                    VisitorChunk::Data => {
                        if stash.len() >= VISITOR_STASH_CAP {
                            // Stash full: reads stay disabled from
                            // here; the periodic probe keeps reset
                            // detection alive.
                            mode = WatchMode::Probing;
                        }
                    }
                    VisitorChunk::ProbePassed => {}
                    VisitorChunk::HalfClosed => mode = WatchMode::Probing,
                    VisitorChunk::Gone => break None,
                }
            }
        }
    };
    match step {
        Some(Ok(t)) => Ok(OpenOutcome::Open(t, stash)),
        Some(Err(e)) => Err(e),
        None => Ok(OpenOutcome::VisitorGone),
    }
}

/// Watch the visitor stream during the backend open: stash payload
/// while reading, then keep watching for a reset with a periodic
/// empty-write probe once reads stop (stash full or EOF observed) —
/// otherwise a reset after a full stash or a half-close would go
/// unnoticed until the phase ends. One branch future, so the select
/// never holds two mutable borrows of the stream.
async fn watch_visitor<S>(stream: &mut S, stash: &mut Vec<u8>, mode: WatchMode) -> VisitorChunk
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ResetVisible,
{
    match mode {
        WatchMode::Reading => read_visitor_chunk(stream, stash).await,
        WatchMode::Probing => {
            // Reads stay disabled (bytes remain in the flow-controlled
            // transport buffer, or EOF is persistent), so detect a
            // reset by probing the write side periodically. A reset
            // fails the empty write; a half-close stays writable, and
            // an inconclusive poll never aborts (the known
            // never-false-abort trade-off).
            tokio::time::sleep(STASH_FULL_PROBE_INTERVAL).await;
            match probe_stream_write(stream).await {
                WriteProbe::Reset => VisitorChunk::Gone,
                WriteProbe::Writable | WriteProbe::Unknown => VisitorChunk::ProbePassed,
            }
        }
    }
}

/// Read one chunk of visitor payload into the stash. EOF is
/// ambiguous on the read side — a remote half-close and a remote
/// reset both read as EOF — so an EOF probes the write side: only a
/// reset removes write permission.
async fn read_visitor_chunk<S>(stream: &mut S, stash: &mut Vec<u8>) -> VisitorChunk
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ResetVisible,
{
    let mut buf = [0u8; 8192];
    // Never exceed the stash cap: limit the read to the remaining
    // capacity — an unrestricted 8192-byte read at CAP-1 would
    // overshoot the documented bound by 8191 bytes.
    let take = VISITOR_STASH_CAP.saturating_sub(stash.len()).min(buf.len());
    match stream.read(&mut buf[..take]).await {
        Ok(0) => match probe_stream_write(stream).await {
            WriteProbe::Reset => VisitorChunk::Gone,
            // Writable: a half-close. Unknown: inconclusive — a
            // backpressured sender can hide a reset. NEITHER is
            // terminal: EOF is persistent (reading again would
            // busy-loop), so reads stop, but the periodic probe keeps
            // reset detection alive until the phase finishes.
            WriteProbe::Writable | WriteProbe::Unknown => VisitorChunk::HalfClosed,
        },
        Ok(n) => {
            stash.extend_from_slice(&buf[..n]);
            VisitorChunk::Data
        }
        Err(_) => VisitorChunk::Gone,
    }
}

/// Result of the single empty-write poll that distinguishes a reset
/// from a half-close.
enum WriteProbe {
    /// The stream accepted the empty write — still writable.
    Writable,
    /// The write failed — the stream was reset.
    Reset,
    /// The poll was pending (connection backpressure or an exhausted
    /// send window) — inconclusive; treated as writable so a
    /// half-close is never mistaken for a reset.
    Unknown,
}

/// Conclusive reset visibility independent of write readiness.
///
/// The empty-write probe pends on the yamux command queue's capacity
/// BEFORE the stream state is examined (yamux 0.14.1 stream.rs
/// poll_write), so under backpressure a processed RST maps to
/// `Unknown` and reset detection stalls until the queue drains. The
/// transport state itself is conclusive: a processed RST sets the
/// yamux state to `Closed`, while a remote half-close (FIN) sets
/// `RecvClosed` — which stays writable — so `is_closed()` is true
/// exactly for a reset (or a fully closed stream), never for a
/// half-close.
pub(crate) trait ResetVisible {
    /// True when the transport already knows the stream is closed.
    fn reset_visible(&self) -> bool;
}

impl ResetVisible for tokio_util::compat::Compat<yamux::Stream> {
    fn reset_visible(&self) -> bool {
        self.get_ref().is_closed()
    }
}

impl ResetVisible for tokio::io::DuplexStream {
    fn reset_visible(&self) -> bool {
        // Duplex has no reset state; the write probe decides.
        false
    }
}

/// Poll an empty write exactly once. A remote reset and a remote
/// half-close read identically (EOF), but only the reset makes the
/// stream non-writable. The empty write carries no payload bytes; a
/// pending poll says nothing about the stream state, so the probe
/// never parks the task.
async fn probe_stream_write<S: tokio::io::AsyncWrite + Unpin + ResetVisible>(
    stream: &mut S,
) -> WriteProbe {
    // Conclusive first: the transport state sees a processed RST even
    // when the command queue is full and the write probe would pend.
    if stream.reset_visible() {
        return WriteProbe::Reset;
    }
    let probe = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_write(cx, &[]));
    match tokio::time::timeout(Duration::ZERO, probe).await {
        Ok(Ok(_)) => WriteProbe::Writable,
        Ok(Err(_)) => WriteProbe::Reset,
        Err(_) => WriteProbe::Unknown,
    }
}

/// Why the PROXY header write failed. Display carries the context
/// only — the I/O cause travels in `source` and the log site renders
/// the chain via `logging::error_chain`, so the operator line is
/// unchanged while the cause stays typed.
#[derive(Debug, thiserror::Error)]
enum ProxyHeaderWriteError {
    #[error("cannot write PROXY header")]
    Io(#[source] std::io::Error),
    /// the opening deadline expired — the backend is not reading.
    #[error("cannot write PROXY header: timed out (backend not reading)")]
    Deadline,
}

/// Write the PROXY header within the remaining opening budget. A
/// backend that accepts TCP but does not read must not hold the
/// stream task, its inbound permit and the backend socket in
/// write_all before any idle timeout exists. Generic over AsyncWrite
/// so the backpressure behavior is unit-testable with a duplex
/// stream.
async fn write_proxy_header<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    bytes: &[u8],
    open_deadline: tokio::time::Instant,
) -> Result<(), ProxyHeaderWriteError> {
    match tokio::time::timeout_at(open_deadline, w.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(ProxyHeaderWriteError::Io(e)),
        Err(_) => Err(ProxyHeaderWriteError::Deadline),
    }
}

/// Build the PROXY header bytes for `mode` (None = off). Destination is
/// the edge address the visitor connected to: the edge IP (from the
/// control connection) plus the frame's edge port — not the control
/// port. For v2-ssl the PP2_CLIENT_SSL flag follows reality: set only
/// when the edge terminated the visitor's TLS (frame.tls_terminated);
/// over passthrough listeners the backend terminates TLS itself, so a
/// plain v2 header is emitted. Pure; unit-tested.
fn proxy_header_bytes(
    mode: ProxyMode,
    visitor: &str,
    edge_ip: Option<IpAddr>,
    dst_port: u16,
    tls_terminated: bool,
) -> Result<Option<Vec<u8>>, &'static str> {
    let addrs = match mode {
        ProxyMode::Off => return Ok(None),
        _ => ProxyAddresses::parse(visitor, edge_ip, dst_port)?,
    };
    Ok(Some(match mode {
        ProxyMode::V1 => proxy_line_v1(&addrs).into_bytes(),
        ProxyMode::V2 => proxy_header_v2(&addrs, false),
        ProxyMode::V2Ssl => proxy_header_v2(&addrs, tls_terminated),
        ProxyMode::Off => return Ok(None),
    }))
}

/// Parsed and validated PROXY addresses: the server-controlled
/// visitor string is split, parsed and canonicalized exactly once, here;
/// the v1/v2 builders only serialize. A family mismatch or a missing
/// destination becomes the same-family zero placeholder, so
/// `src` and `dst` always share a family.
struct ProxyAddresses {
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

impl ProxyAddresses {
    fn parse(visitor: &str, dst_ip: Option<IpAddr>, dst_port: u16) -> Result<Self, &'static str> {
        let (src_ip, src_port) = split_host_port(visitor);
        if src_ip.is_empty() {
            return Err("empty visitor address");
        }
        // strict like both builders were — the visitor address is
        // server-authoritative (a real SocketAddr), so it must parse. A
        // text line must never carry garbage: unparseable input (CRLF,
        // spaces, extra fields) would be interpolated verbatim and allow
        // forged PROXY lines / request smuggling from a buggy or
        // malicious server. Parse failure errors out and the caller drops
        // the stream.
        let src = src_ip
            .parse::<IpAddr>()
            .map_err(|_| {
                // static message — the visitor address is
                // server-controlled and must never reach a log line raw.
                "unparseable visitor address"
            })?
            .to_canonical();
        // Port sanitized: non-numeric → 0, never interpolated raw.
        let src_port = src_port.parse::<u16>().unwrap_or(0);
        let dst = match (src, dst_ip.map(|a| a.to_canonical())) {
            (IpAddr::V4(_), Some(IpAddr::V4(d))) => IpAddr::V4(d),
            (IpAddr::V6(_), Some(IpAddr::V6(d))) => IpAddr::V6(d),
            (IpAddr::V4(_), _) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            (IpAddr::V6(_), _) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        Ok(Self {
            src,
            src_port,
            dst,
            dst_port,
        })
    }
}

/// Serialize a PROXY protocol v1 line:
/// `PROXY TCP4|TCP6 <src-ip> <dst-ip> <src-port> <dst-port>\r\n`.
/// Source = visitor (from the stream frame, server-authoritative), dest =
/// the edge address the visitor connected to. Pure serialization of
/// already-parsed addresses.
fn proxy_line_v1(addrs: &ProxyAddresses) -> String {
    let family = match addrs.src {
        IpAddr::V4(_) => "TCP4",
        IpAddr::V6(_) => "TCP6",
    };
    format!(
        "PROXY {family} {} {} {} {}\r\n",
        addrs.src, addrs.dst, addrs.src_port, addrs.dst_port
    )
}

/// PROXY protocol v2 signature (\r\n\r\n\0\r\nQUIT\n).
const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Serialize a PROXY protocol v2 binary header: signature, ver/cmd
/// (0x21), family+protocol (0x11 TCP4 / 0x21 TCP6), length, src/dst
/// addresses and ports, and — when `ssl` — the PP2_TYPE_SSL TLV with the
/// PP2_CLIENT_SSL bit set ("visitor→edge was TLS, edge→backend is
/// plaintext"). Pure serialization of already-parsed addresses;
/// the family-mismatch placeholder and missing-destination handling
/// were resolved by `ProxyAddresses::parse`.
fn proxy_header_v2(addrs: &ProxyAddresses, ssl: bool) -> Vec<u8> {
    // parse() guarantees src and dst share a family; the mismatched arms
    // are kept total so a future change to that invariant degrades to a
    // placeholder header instead of a panic.
    let (fam, mut block) = match (addrs.src, addrs.dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (0x11u8, {
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }),
        (IpAddr::V6(s), IpAddr::V6(d)) => (0x21u8, {
            let mut b = Vec::with_capacity(36);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }),
        (IpAddr::V4(s), _) => (0x11u8, {
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&[0, 0, 0, 0]);
            b
        }),
        (IpAddr::V6(s), _) => (0x21u8, {
            let mut b = Vec::with_capacity(36);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&[0u8; 16]);
            b
        }),
    };
    block.extend_from_slice(&addrs.src_port.to_be_bytes());
    block.extend_from_slice(&addrs.dst_port.to_be_bytes());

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
    out
}

/// Split "ip:port" (IPv6 bracketed) into (ip, port); missing port → 0.
/// intentionally NOT the shared config port rule — this parses the
/// server-serialized peer string from the stream-open frame (wire data
/// that always carries a port); the "0" fallback is defensive only.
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

    /// Test double whose transport already knows the stream is closed
    /// (a processed RST) while the write side would still accept bytes.
    struct PresetReset(tokio::io::DuplexStream);

    impl tokio::io::AsyncRead for PresetReset {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for PresetReset {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, data)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl ResetVisible for PresetReset {
        fn reset_visible(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn conclusive_reset_state_short_circuits_the_write_probe() {
        // Regression: under command-queue backpressure the empty-write
        // probe pends (yamux checks queue capacity before the stream
        // state) and maps to Unknown — a processed RST stayed
        // undetected. The conclusive transport-state check must fire
        // FIRST, before any write poll: here the write side would
        // happily accept bytes, yet the probe must report Reset.
        let (a, _b) = tokio::io::duplex(64);
        let mut stream = PresetReset(a);
        let probe = probe_stream_write(&mut stream).await;
        assert!(
            matches!(probe, WriteProbe::Reset),
            "a conclusive reset state must short-circuit the write probe"
        );
    }

    #[tokio::test]
    async fn duplex_probe_still_uses_the_write_side() {
        // The duplex fallback keeps the old behavior: no transport
        // state, so the empty-write probe decides.
        let (mut a, _b) = tokio::io::duplex(64);
        let probe = probe_stream_write(&mut a).await;
        assert!(matches!(probe, WriteProbe::Writable));
    }

    /// Test helper: parse + serialize a v1 line (mirrors
    /// proxy_header_bytes for ProxyMode::V1).
    fn v1(visitor: &str, dst: Option<IpAddr>, port: u16) -> Result<String, &'static str> {
        Ok(proxy_line_v1(&ProxyAddresses::parse(visitor, dst, port)?))
    }

    /// Test helper: parse + serialize a v2 header.
    fn v2(
        visitor: &str,
        dst: Option<IpAddr>,
        port: u16,
        ssl: bool,
    ) -> Result<Vec<u8>, &'static str> {
        Ok(proxy_header_v2(
            &ProxyAddresses::parse(visitor, dst, port)?,
            ssl,
        ))
    }
    use super::*;

    fn v4(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn route_table_lookup_is_exact_and_normalized() {
        // keys are normalized ONCE at construction; a stream-open key
        // in any case/trailing-dot variant hits the same entry, and
        // an unknown key misses — one hash lookup, no per-open scan.
        let routes = vec![
            RouteConfig {
                edge: jumar_common::parse_edge("App.Example.COM:443").expect("valid route"),
                backend: "127.0.0.1:3000".to_string(),
                proxy_protocol: Default::default(),
            },
            RouteConfig {
                edge: jumar_common::parse_edge(":8443").expect("valid route"),
                backend: "127.0.0.1:8443".to_string(),
                proxy_protocol: Default::default(),
            },
        ];
        let table = RouteTable::new(&routes);
        assert_eq!(table.len(), 2);

        let hit = RouteKey {
            port: 443,
            hostname: Some("app.example.com.".to_string()),
        }
        .normalized();
        assert_eq!(
            table.get(&hit).map(|e| e.config.backend.as_str()),
            Some("127.0.0.1:3000")
        );

        let any_host = RouteKey {
            port: 8443,
            hostname: None,
        };
        assert_eq!(
            table.get(&any_host).map(|e| e.config.backend.as_str()),
            Some("127.0.0.1:8443")
        );

        let miss = RouteKey {
            port: 443,
            hostname: Some("other.example.com".to_string()),
        }
        .normalized();
        assert!(table.get(&miss).is_none());
    }

    #[tokio::test]
    async fn open_frame_rejects_oversized_payload_before_allocation() {
        // the length check happens before any allocation, so a
        // declared 1 MiB payload is refused after the 4-byte header.
        let (mut a, mut b) = tokio::io::duplex(64);
        b.write_u32_le(MAX_OPEN_FRAME_PAYLOAD + 1).await.unwrap();
        let err = read_open_frame(&mut a).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // The general 1 MiB control-frame max must not apply here.
        let (mut a2, mut b2) = tokio::io::duplex(64);
        b2.write_u32_le(jumar_common::control::frame::MAX_FRAME_PAYLOAD)
            .await
            .unwrap();
        let err = read_open_frame(&mut a2).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn open_frame_decodes_within_the_cap() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let msg = StreamOpenV4 {
            port: 443,
            hostname: Some("a.example.com".into()),
            peer: "203.0.113.7:51234".into(),
            tls_terminated: true,
        };
        let payload = msg.encode_to_vec();
        b.write_u32_le(payload.len() as u32).await.unwrap();
        b.write_all(&payload).await.unwrap();
        let got = read_open_frame(&mut a).await.unwrap();
        assert_eq!(got.port, 443);
        assert_eq!(got.hostname.as_deref(), Some("a.example.com"));
        assert_eq!(got.peer, "203.0.113.7:51234");
        assert!(got.tls_terminated);
    }

    #[test]
    fn check_hostname_enforces_the_dns_length_limit() {
        assert!(check_hostname(&None).is_ok());
        assert!(check_hostname(&Some("a.example.com".into())).is_ok());
        assert!(check_hostname(&Some("a".repeat(253))).is_ok());
        assert!(check_hostname(&Some("a".repeat(254))).is_err());
        assert!(check_hostname(&Some("x".repeat(4096))).is_err());
    }

    #[test]
    fn drop_reason_display_matches_the_historical_log_lines() {
        // the one log site must render exactly what the nine copied
        // warn! sites rendered before.
        assert_eq!(
            DropReason::InvalidPort(70000).to_string(),
            "stream-open frame with invalid port 70000"
        );
        assert_eq!(
            DropReason::Hostname {
                reason: "oversized hostname",
                len: 300
            }
            .to_string(),
            "stream-open frame with oversized hostname (300 bytes) — dropping stream"
        );
        assert_eq!(
            DropReason::NoRoute {
                label: "example.com:443".to_string()
            }
            .to_string(),
            "request for \"example.com:443\": no local route, dropping stream"
        );
        assert_eq!(
            DropReason::Peer {
                label: "example.com:443".to_string(),
                reason: "oversized peer address",
                len: 200
            }
            .to_string(),
            "request for \"example.com:443\": oversized peer address (200 bytes) — dropping stream"
        );
        assert_eq!(
            DropReason::InvalidBackend {
                label: "example.com:443".to_string(),
                backend: "bad".to_string()
            }
            .to_string(),
            "request for \"example.com:443\": invalid backend address \"bad\""
        );
    }

    #[test]
    fn proxy_line_ipv4_both() {
        assert_eq!(
            v1("203.0.113.7:51234", v4("192.0.2.10"), 443).unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_ipv6_both() {
        assert_eq!(
            v1("[2001:db8::7]:51234", v4("2001:db8::10"), 443).unwrap(),
            "PROXY TCP6 2001:db8::7 2001:db8::10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_family_mismatch_uses_placeholder() {
        // IPv4 visitor, IPv6 edge -> TCP4 with placeholder dst; the
        // frame's edge port is still emitted.
        assert_eq!(
            v1("203.0.113.7:51234", v4("2001:db8::10"), 465).unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 465\r\n"
        );
        // IPv6 visitor, IPv4 edge -> TCP6 with placeholder dst.
        assert_eq!(
            v1("[2001:db8::7]:51234", v4("192.0.2.10"), 443).unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_canonicalizes_mapped_addresses() {
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d.
        assert_eq!(
            v1("[::ffff:203.0.113.7]:51234", v4("192.0.2.10"), 443).unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_line_rejects_empty_visitor() {
        assert!(v1("", v4("192.0.2.10"), 443).is_err());
    }

    #[test]
    fn proxy_line_v1_rejects_garbage_visitor_addresses() {
        // a buggy or malicious server must not be able to inject
        // CRLF, spaces or extra fields into the text line.
        assert!(v1("not-an-ip:1234", v4("192.0.2.10"), 443).is_err());
        // CRLF in the IP position → unparseable → error, stream dropped.
        assert!(v1("1.2.3.4\r\nPROXY TCP4 6.6.6.6:80", v4("192.0.2.10"), 443).is_err());
        // Space-based field forgery in the IP position → error.
        assert!(v1("1.2.3.4 6.6.6.6:80", v4("192.0.2.10"), 443).is_err());
    }

    #[test]
    fn proxy_line_v1_sanitizes_non_numeric_port() {
        // like the v2 path — a non-numeric port becomes 0, never
        // interpolated raw into the line. A CRLF payload in the port
        // position is neutralized the same way: the emitted line is clean.
        assert_eq!(
            v1("203.0.113.7:abc", v4("192.0.2.10"), 443).unwrap(),
            "PROXY TCP4 203.0.113.7 192.0.2.10 0 443\r\n"
        );
        assert_eq!(
            v1(
                "1.2.3.4:80\r\nPROXY TCP4 6.6.6.6 1.1.1.1 80 443\r\n",
                v4("192.0.2.10"),
                443
            )
            .unwrap(),
            "PROXY TCP4 1.2.3.4 192.0.2.10 0 443\r\n"
        );
    }

    #[test]
    fn proxy_line_missing_destination_uses_placeholder() {
        // edge IP unknown (peer_addr() failed) -> placeholder IP, but
        // the frame's edge port is still emitted.
        assert_eq!(
            v1("203.0.113.7:51234", None, 2525).unwrap(),
            "PROXY TCP4 203.0.113.7 0.0.0.0 51234 2525\r\n"
        );
        assert_eq!(
            v1("[2001:db8::7]:51234", None, 443).unwrap(),
            "PROXY TCP6 2001:db8::7 :: 51234 443\r\n"
        );
    }

    #[test]
    fn proxy_v2_ipv4_exact_bytes() {
        let h = v2("203.0.113.7:51234", v4("192.0.2.10"), 443, false).unwrap();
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
        let h = v2("[2001:db8::7]:51234", v4("2001:db8::10"), 443, false).unwrap();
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
    fn proxy_v2_family_mismatch_and_missing_destination_use_placeholder() {
        // carry over: v4 visitor + v6 edge → TCP4 with 0.0.0.0 dst.
        let h = v2("203.0.113.7:51234", v4("2001:db8::10"), 443, false).unwrap();
        assert_eq!(&h[13], &0x11);
        assert_eq!(&h[20..24], &[0, 0, 0, 0]);
        // v6 visitor + missing edge → TCP6 with :: dst.
        let h = v2("[2001:db8::7]:51234", None, 443, false).unwrap();
        assert_eq!(&h[13], &0x21);
        assert_eq!(&h[32..48], &[0u8; 16]);
    }

    #[test]
    fn proxy_v2_ssl_appends_client_ssl_tlv() {
        let plain = v2("203.0.113.7:51234", v4("192.0.2.10"), 443, false).unwrap();
        let ssl = v2("203.0.113.7:51234", v4("192.0.2.10"), 443, true).unwrap();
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
        // Dual-stack listener shows IPv4 visitors as ::ffff:a.b.c.d.
        let h = v2("[::ffff:203.0.113.7]:51234", v4("192.0.2.10"), 443, false).unwrap();
        assert_eq!(&h[13], &0x11, "mapped visitor must encode as TCP4");
        assert_eq!(&h[16..20], &[203, 0, 113, 7]);
        assert!(v2("", v4("192.0.2.10"), 443, false).is_err());
        assert!(v2("not-an-ip:1", v4("192.0.2.10"), 443, false).is_err());
    }

    #[test]
    fn proxy_header_bytes_off_is_none() {
        assert!(
            proxy_header_bytes(ProxyMode::Off, "203.0.113.7:1", v4("192.0.2.10"), 443, true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn proxy_header_bytes_v2ssl_flag_follows_tls_terminated() {
        // the PP2_CLIENT_SSL flag is set only when the edge
        // terminated the visitor's TLS. Edge-terminated (https/sni)
        // -> flag set; passthrough (TLS end-to-end) -> plain v2 header.
        let terminated = proxy_header_bytes(
            ProxyMode::V2Ssl,
            "203.0.113.7:51234",
            v4("192.0.2.10"),
            465,
            true,
        )
        .unwrap()
        .unwrap();
        let passthrough = proxy_header_bytes(
            ProxyMode::V2Ssl,
            "203.0.113.7:51234",
            v4("192.0.2.10"),
            25,
            false,
        )
        .unwrap()
        .unwrap();
        let plain_v2 = proxy_header_bytes(
            ProxyMode::V2,
            "203.0.113.7:51234",
            v4("192.0.2.10"),
            25,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(terminated.len(), plain_v2.len() + 8, "SSL TLV appended");
        assert_eq!(passthrough, plain_v2, "no SSL TLV over passthrough");
        // The destination port follows the frame's edge port (TCP4 layout:
        // dport at bytes 26..28).
        assert_eq!(&terminated[26..28], &465u16.to_be_bytes());
        assert_eq!(&passthrough[26..28], &25u16.to_be_bytes());
    }

    #[test]
    fn proxy_line_unparseable_visitor_static_error() {
        // the error must not embed the server-controlled address
        // (log flooding / Unicode forging via a malicious server).
        let evil = "evil\u{2028}\u{202e}forged\r\nPROXY TCP4 1.2.3.4 5.6.7.8 1 443";
        let err = v1(evil, v4("192.0.2.10"), 443).unwrap_err();
        assert_eq!(err.to_string(), "unparseable visitor address");
        assert!(!err.to_string().contains("evil"));
    }

    #[test]
    fn proxy_v2_unparseable_visitor_static_error() {
        // same for the binary v2 path.
        let evil = "evil\u{2028}forged";
        let err = v2(evil, v4("192.0.2.10"), 443, false).unwrap_err();
        assert_eq!(err.to_string(), "unparseable visitor address");
        assert!(!err.to_string().contains("evil"));
    }

    #[test]
    fn check_peer_caps_oversized_only_when_proxy_on() {
        assert!(check_peer("203.0.113.7:51234", ProxyMode::V1).is_ok());
        assert!(check_peer("[2001:db8::7]:51234", ProxyMode::V2).is_ok());
        // Unused when PROXY is off — no false drops.
        assert!(check_peer(&"x".repeat(200), ProxyMode::Off).is_ok());
        // Oversized rejected on every PROXY mode; boundary accepted.
        assert!(check_peer(&"x".repeat(200), ProxyMode::V1).is_err());
        assert!(check_peer(&"x".repeat(200), ProxyMode::V2Ssl).is_err());
        assert!(check_peer(&"x".repeat(128), ProxyMode::V1).is_ok());
        assert!(check_peer(&"x".repeat(129), ProxyMode::V1).is_err());
    }

    #[test]
    fn log_budget_saturates_and_never_wraps() {
        // warnings stop once the budget is exhausted; the counter
        // saturates at 0 instead of wrapping to a huge value.
        let b = LogTokens::new(2);
        assert!(b.take());
        assert!(b.take());
        assert!(!b.take());
        assert!(!b.take());
        assert_eq!(b.remaining(), 0);
    }

    // ------------------------------------------------------------------
    // flood regression — every server-controlled warning path in
    // handle_request must draw from the per-connection budget.
    // ------------------------------------------------------------------

    fn open_frame_bytes(port: u32, hostname: Option<&str>) -> Vec<u8> {
        let msg = StreamOpenV4 {
            port,
            hostname: hostname.map(str::to_string),
            peer: "203.0.113.7:51234".into(),
            tls_terminated: false,
        };
        let payload = msg.encode_to_vec();
        let mut out = (payload.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&payload);
        out
    }

    #[tokio::test]
    async fn proxy_header_write_times_out_on_a_backpressured_backend() {
        // duplex capacity 8 < header 64: the write blocks after 8
        // bytes — the deterministic stand-in for a backend that
        // accepts TCP but never reads (zero window). The opening
        // deadline must fire instead of parking the task forever.
        // The read half stays alive (dropping it would fail the
        // write with BrokenPipe instead of blocking).
        let (mut w, _r) = tokio::io::duplex(8);
        let header = vec![b'x'; 64];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let err = write_proxy_header(&mut w, &header, deadline)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyHeaderWriteError::Deadline));
    }

    #[test]
    fn proxy_header_write_error_display_is_context_only_and_keeps_the_source() {
        // pinned operator lines; the I/O cause stays typed in source
        // and renders via error_chain.
        let e = ProxyHeaderWriteError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "pipe broken",
        ));
        assert_eq!(e.to_string(), "cannot write PROXY header");
        let src = std::error::Error::source(&e).expect("io source kept");
        assert_eq!(
            src.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(
            jumar_common::logging::error_chain(&e),
            "cannot write PROXY header: pipe broken"
        );
        assert_eq!(
            jumar_common::logging::error_chain(&ProxyHeaderWriteError::Deadline),
            "cannot write PROXY header: timed out (backend not reading)"
        );
    }

    #[tokio::test]
    async fn proxy_header_write_succeeds_within_the_deadline() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let header = b"PROXY TCP4 203.0.113.7 198.51.100.1 51234 443\r\n";
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        write_proxy_header(&mut w, header, deadline).await.unwrap();
        let mut buf = vec![0u8; header.len()];
        r.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, header);
    }

    async fn run_one_stream(
        budget: Arc<LogTokens>,
        routes: Arc<RouteTable>,
        frame: Option<Vec<u8>>,
        open_frame_timeout: Duration,
    ) {
        let (a, mut b) = tokio::io::duplex(4096);
        if let Some(bytes) = frame {
            b.write_all(&bytes).await.unwrap();
        }
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        handle_request(
            a,
            permit,
            DataPlaneConfig {
                routes,
                edge_ip: None,
                backend_connect_timeout: Duration::from_millis(50),
                open_frame_timeout,
                stream_idle_timeout: Duration::ZERO,
                proxy_log_budget: budget,
            },
        )
        .await;
    }

    #[tokio::test]
    async fn every_stream_open_warning_path_draws_from_the_budget() {
        let routes: Arc<RouteTable> = Arc::new(RouteTable::default());
        let flooded = |budget: &Arc<LogTokens>| {
            assert_eq!(
                budget.remaining(),
                0,
                "budget must be exhausted by the flood"
            );
            assert!(!budget.take(), "further warnings must be suppressed");
        };

        // Invalid-port path.
        let budget = Arc::new(LogTokens::new(2));
        for _ in 0..4 {
            run_one_stream(
                budget.clone(),
                routes.clone(),
                Some(open_frame_bytes(0, None)),
                Duration::from_secs(1),
            )
            .await;
        }
        flooded(&budget);

        // No-local-route path (valid frame, empty route table).
        let budget = Arc::new(LogTokens::new(2));
        for _ in 0..4 {
            run_one_stream(
                budget.clone(),
                routes.clone(),
                Some(open_frame_bytes(443, Some("a.example.com"))),
                Duration::from_secs(1),
            )
            .await;
        }
        flooded(&budget);

        // Read-failure path (declared length beyond the cap).
        let budget = Arc::new(LogTokens::new(2));
        for _ in 0..4 {
            run_one_stream(
                budget.clone(),
                routes.clone(),
                Some(0xffff_ffffu32.to_le_bytes().to_vec()),
                Duration::from_secs(1),
            )
            .await;
        }
        flooded(&budget);

        // Oversized-hostname path.
        let budget = Arc::new(LogTokens::new(2));
        for _ in 0..4 {
            run_one_stream(
                budget.clone(),
                routes.clone(),
                Some(open_frame_bytes(443, Some(&"a".repeat(254)))),
                Duration::from_secs(1),
            )
            .await;
        }
        flooded(&budget);

        // Open-frame timeout path (peer sends nothing).
        let budget = Arc::new(LogTokens::new(2));
        for _ in 0..4 {
            run_one_stream(
                budget.clone(),
                routes.clone(),
                None,
                Duration::from_millis(20),
            )
            .await;
        }
        flooded(&budget);
    }

    // ------------------------------------------------------------------
    // reset-aware backend open: a visitor that goes away during a slow
    // backend dial must abort the stream task promptly, and payload
    // that arrived meanwhile must not be lost.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn visitor_reset_during_backend_open_aborts_promptly() {
        let (mut a, b) = tokio::io::duplex(64);
        drop(b); // visitor gone: the stream reads EOF
        let phase = std::future::pending::<Result<(), OpenError>>();
        let outcome =
            tokio::time::timeout(Duration::from_secs(5), open_with_reset_abort(&mut a, phase))
                .await
                .expect("the abort must not wait for the phase to complete");
        assert!(matches!(outcome, Ok(OpenOutcome::VisitorGone)));
    }

    #[tokio::test]
    async fn visitor_payload_arriving_during_the_open_is_stashed_not_lost() {
        // duplex capacity 4 < payload 8: the writer blocks until the
        // open loop has drained at least 4 bytes into the stash, and
        // only then completes the phase — so the stash deterministically
        // holds part of the payload; the rest must remain readable
        // from the stream afterwards.
        let (mut a, mut b) = tokio::io::duplex(4);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let writer = tokio::spawn(async move {
            b.write_all(b"PAYLOAD!").await.unwrap();
            tx.send(()).unwrap();
            b
        });
        let phase = async move {
            let _ = rx.await;
            Ok::<u8, OpenError>(1)
        };
        let outcome = open_with_reset_abort(&mut a, phase).await.unwrap();
        let OpenOutcome::Open(1, stash) = outcome else {
            panic!("expected the open to complete, got VisitorGone");
        };
        assert!(stash.len() >= 4, "stash holds only {stash:?}");
        drop(writer.await.unwrap()); // visitor closes: EOF on `a`
        let mut rest = Vec::new();
        a.read_to_end(&mut rest).await.unwrap();
        let mut all = stash;
        all.extend_from_slice(&rest);
        assert_eq!(all, b"PAYLOAD!");
    }

    #[tokio::test]
    async fn half_close_during_the_open_does_not_abort_the_phase() {
        // EOF with a still-writable stream is a half-close, not a
        // reset: the phase must keep running and complete normally.
        // The phase signals its first poll, which happens in the same
        // select pass that processes the already-pending EOF, so the
        // half-close has definitely been classified by the time the
        // test lets the phase complete.
        let (mut a, mut b) = tokio::io::duplex(64);
        b.shutdown().await.unwrap(); // visitor half-closes; `a` stays writable
        let (polled_tx, polled_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let phase = async move {
            let _ = polled_tx.send(());
            let _ = rx.await;
            Ok::<u8, OpenError>(1)
        };
        let helper = tokio::spawn(async move { open_with_reset_abort(&mut a, phase).await });
        polled_rx.await.unwrap();
        tx.send(()).unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(5), helper)
            .await
            .expect("the phase must complete after a half-close")
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, OpenOutcome::Open(1, _)));
    }

    #[tokio::test]
    async fn reset_after_the_stash_fills_is_still_detected() {
        // Regression: once the stash is full the read branch disables,
        // so reset detection switches to the periodic write probe — a
        // visitor that fills the stash and then resets must still
        // abort the open promptly instead of waiting for the phase.
        let (mut a, mut b) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            // Exactly the cap: the reader stashes all of it, then the
            // visitor resets (dropping the peer fails later writes).
            let payload = vec![b'x'; VISITOR_STASH_CAP];
            b.write_all(&payload).await.unwrap();
            drop(b);
        });
        let phase = std::future::pending::<Result<(), OpenError>>();
        let outcome =
            tokio::time::timeout(Duration::from_secs(5), open_with_reset_abort(&mut a, phase))
                .await
                .expect("a reset after a full stash must still be detected");
        assert!(matches!(outcome, Ok(OpenOutcome::VisitorGone)));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn reset_after_half_close_still_aborts_the_open() {
        // Regression: EOF + writable probe classified a half-close and
        // DISABLED monitoring entirely — a reset after the FIN went
        // undetected until the phase ended. Monitoring must stay
        // active: the periodic probe observes the reset and aborts.
        let (mut a, mut b) = tokio::io::duplex(64);
        b.shutdown().await.unwrap(); // FIN: `a` reads EOF, stays writable
        let phase = std::future::pending::<Result<(), OpenError>>();
        let helper = tokio::spawn(async move { open_with_reset_abort(&mut a, phase).await });
        // let the EOF + probe classify the half-close (probing mode),
        // then reset: dropping the peer fails later writes
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(b);
        let outcome = tokio::time::timeout(Duration::from_secs(5), helper)
            .await
            .expect("the reset after the half-close must abort the phase")
            .expect("task joined");
        assert!(matches!(outcome, Ok(OpenOutcome::VisitorGone)));
    }

    #[tokio::test]
    async fn stash_read_is_capped_at_the_remaining_capacity() {
        // Boundary: stash at CAP-1 with an 8192-byte chunk readable —
        // the read must be limited to the remaining 1 byte, not
        // overshoot the documented cap by 8191 bytes.
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        b.write_all(&[0u8; 8192]).await.unwrap();
        let mut stash = vec![0u8; VISITOR_STASH_CAP - 1];
        let chunk = read_visitor_chunk(&mut a, &mut stash).await;
        assert!(matches!(chunk, VisitorChunk::Data));
        assert_eq!(stash.len(), VISITOR_STASH_CAP);
    }

    #[tokio::test]
    async fn backend_open_errors_propagate_through_the_race() {
        let (mut a, _b) = tokio::io::duplex(64);
        let phase = async { Err::<u8, OpenError>(OpenError::ProxyBuild("bad peer")) };
        let outcome = open_with_reset_abort(&mut a, phase).await;
        assert!(matches!(outcome, Err(OpenError::ProxyBuild("bad peer"))));
    }

    #[tokio::test]
    async fn idle_pipe_teardown_logs_through_the_budget() {
        // a silent backend and a silent visitor: the idle timeout fires
        // and the adapter logs it through the per-connection budget
        // (common stays log-free).
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind backend listener");
        let backend_port = listener.local_addr().expect("local addr").port();
        let backend = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.expect("accept backend");
            // accept and stay silent until the pipe tears down
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let routes = Arc::new(RouteTable::new(&[RouteConfig {
            edge: jumar_common::parse_edge(":443").expect("valid route"),
            backend: format!("127.0.0.1:{backend_port}"),
            proxy_protocol: ProxyMode::Off,
        }]));
        let budget = Arc::new(LogTokens::new(8));
        let (a, mut b) = tokio::io::duplex(4096);
        b.write_all(&open_frame_bytes(443, None)).await.unwrap();
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        let done = tokio::spawn(handle_request(
            a,
            permit,
            DataPlaneConfig {
                routes,
                edge_ip: None,
                backend_connect_timeout: Duration::from_secs(5),
                open_frame_timeout: Duration::from_secs(5),
                stream_idle_timeout: Duration::from_millis(150),
                proxy_log_budget: budget.clone(),
            },
        ));
        tokio::time::timeout(Duration::from_secs(5), done)
            .await
            .expect("the pipe must idle out")
            .unwrap();
        assert_eq!(
            budget.remaining(),
            7,
            "the idle teardown draws exactly one budget token"
        );
        backend.abort();
    }

    #[tokio::test]
    async fn payload_pipelined_with_the_open_frame_reaches_the_backend() {
        // The visitor sends its first payload bytes together with the
        // open frame and half-closes immediately — the bytes must reach
        // the backend regardless of whether the open loop stashed them
        // or the pipe read them directly.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind backend listener");
        let backend_port = listener.local_addr().expect("local addr").port();
        let backend = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept backend");
            let mut buf = Vec::new();
            socket.read_to_end(&mut buf).await.expect("read payload");
            buf
        });
        let routes = Arc::new(RouteTable::new(&[RouteConfig {
            edge: jumar_common::parse_edge(":443").expect("valid route"),
            backend: format!("127.0.0.1:{backend_port}"),
            proxy_protocol: ProxyMode::Off,
        }]));
        let (a, mut b) = tokio::io::duplex(4096);
        let mut bytes = open_frame_bytes(443, None);
        bytes.extend_from_slice(b"PAYLOAD");
        b.write_all(&bytes).await.unwrap();
        b.shutdown().await.unwrap(); // visitor half-closes right after
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        let done = tokio::spawn(handle_request(
            a,
            permit,
            DataPlaneConfig {
                routes,
                edge_ip: None,
                backend_connect_timeout: Duration::from_secs(5),
                open_frame_timeout: Duration::from_secs(5),
                stream_idle_timeout: Duration::from_secs(5),
                proxy_log_budget: Arc::new(LogTokens::new(8)),
            },
        ));
        let received = tokio::time::timeout(Duration::from_secs(10), backend)
            .await
            .expect("backend must see the payload promptly")
            .unwrap();
        assert_eq!(received, b"PAYLOAD");
        tokio::time::timeout(Duration::from_secs(10), done)
            .await
            .expect("handle_request must finish after the half-close")
            .unwrap();
    }
}

/// Seeded fuzz targets for the stream-open frame. The seed/PRNG
/// helpers are shared with jumar_common's fuzz module via include!
/// (the git_info.rs precedent) — the logic lives in one place.
#[cfg(test)]
mod fuzz {
    use super::*;

    include!("../../build-support/fuzz.rs");

    const ITERATIONS: u64 = 20_000;

    /// u32 LE length + payload bytes.
    fn frame_bytes(payload: &[u8]) -> Vec<u8> {
        let mut buf = (payload.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(payload);
        buf
    }

    /// A valid StreamOpenV4 with random content.
    fn valid_open(rng: &mut Rng) -> StreamOpenV4 {
        StreamOpenV4 {
            port: 1 + rng.below(65535) as u32,
            hostname: if rng.below(2) == 0 {
                Some(format!("h{}.example.com", rng.below(1000)))
            } else {
                None
            },
            peer: format!("10.89.0.{}", 1 + rng.below(254) as u32),
            tls_terminated: rng.below(2) == 0,
        }
    }

    /// A valid StreamOpenV4 whose prost encoding is exactly `target`
    /// bytes. The peer string is the size knob (prost omits default
    /// fields, so a non-empty peer adds 1 + varint(len) + len bytes);
    /// the loop absorbs the length-varint steps. `target` must be at
    /// least the size of the fixed fields (~20 bytes).
    fn open_sized(target: usize) -> StreamOpenV4 {
        let mut msg = StreamOpenV4 {
            port: 443,
            hostname: Some("h.example.com".to_string()),
            peer: String::new(),
            tls_terminated: true,
        };
        for _ in 0..128 {
            let n = msg.encode_to_vec().len();
            if n == target {
                return msg;
            }
            if n < target {
                msg.peer.push_str(&"x".repeat(target - n));
            } else {
                let excess = n - target;
                assert!(
                    excess <= msg.peer.len(),
                    "target {target} below the fixed fields"
                );
                msg.peer.truncate(msg.peer.len() - excess);
            }
        }
        panic!("cannot size StreamOpenV4 to {target} bytes");
    }

    /// Deterministic boundary cases with REAL payload bytes: tiny
    /// frames, 255/256/257, exact-cap and cap+1. The random target
    /// below caps generated payloads at 256 bytes, so a valid
    /// exact-cap frame never occurs there — the accepted path at the
    /// cap is exercised here, with round-trip equality.
    #[tokio::test]
    async fn stream_open_frame_boundary_cases() {
        // hand-built tiny frame: field 1 (port) varint 1 = 2 bytes
        let buf = frame_bytes(&[0x08, 0x01]);
        let mut cur = &buf[..];
        let decoded = read_open_frame(&mut cur).await.expect("tiny valid frame");
        assert_eq!(decoded.port, 1);
        assert_eq!(cur.len(), 0, "consumed exactly 4 + len");

        for target in [
            64usize,
            255,
            256,
            257,
            4095,
            MAX_OPEN_FRAME_PAYLOAD as usize,
        ] {
            let msg = open_sized(target);
            let payload = msg.encode_to_vec();
            assert_eq!(payload.len(), target);
            let buf = frame_bytes(&payload);
            let mut cur = &buf[..];
            let decoded = read_open_frame(&mut cur)
                .await
                .unwrap_or_else(|e| panic!("valid in-cap frame rejected: {e} (target={target})"));
            assert_eq!(decoded, msg, "round-trip equality (target={target})");
            assert_eq!(cur.len(), 0, "consumed exactly 4 + len (target={target})");
        }

        // cap+1: rejected at the length check
        let msg = open_sized(MAX_OPEN_FRAME_PAYLOAD as usize + 1);
        let buf = frame_bytes(&msg.encode_to_vec());
        let mut cur = &buf[..];
        assert!(
            read_open_frame(&mut cur).await.is_err(),
            "cap+1 must be rejected"
        );

        // declared in-cap length, truncated payload
        let payload = open_sized(256).encode_to_vec();
        let mut buf = 256u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&payload[..payload.len() - 1]);
        let mut cur = &buf[..];
        assert!(
            read_open_frame(&mut cur).await.is_err(),
            "truncated payload must fail"
        );

        // in-cap length, invalid protobuf payload
        let mut buf = 8u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&[0xff; 8]);
        let mut cur = &buf[..];
        assert!(
            read_open_frame(&mut cur).await.is_err(),
            "invalid protobuf must fail"
        );
    }

    #[tokio::test]
    async fn stream_open_frame_caps_hold() {
        let master = master_seed();
        eprintln!(
            "fuzz stream_open: master_seed={master} \
             (reproduce: JUMAR_FUZZ_SEED={master} cargo test -p jumar-client fuzz -- --nocapture)"
        );
        let mut rng = Rng(master ^ 0x5EED_C11E);
        let mut exact_valid = 0u64;
        let mut truncated = 0u64;
        for i in 0..ITERATIONS {
            let buf = match rng.below(10) {
                // exact valid frame: must parse and round-trip
                0..=3 => {
                    exact_valid += 1;
                    let msg = valid_open(&mut rng);
                    let buf = frame_bytes(&msg.encode_to_vec());
                    let mut cur = &buf[..];
                    let decoded = read_open_frame(&mut cur).await.unwrap_or_else(|e| {
                        panic!("exact valid frame rejected: {e} iteration={i} master_seed={master}")
                    });
                    assert_eq!(
                        decoded, msg,
                        "round-trip mismatch: iteration={i} master_seed={master}"
                    );
                    assert_eq!(
                        cur.len(),
                        0,
                        "consumed mismatch: iteration={i} master_seed={master}"
                    );
                    continue;
                }
                // valid frame with a DECLARED length beyond the bytes
                // present: the read must fail (derivable rejection)
                4..=5 => {
                    truncated += 1;
                    let msg = valid_open(&mut rng);
                    let payload = msg.encode_to_vec();
                    let declared = payload.len() as u32 + 1 + rng.below(64) as u32;
                    let mut buf = declared.to_le_bytes().to_vec();
                    buf.extend_from_slice(&payload);
                    let mut cur = &buf[..];
                    assert!(
                        read_open_frame(&mut cur).await.is_err(),
                        "declared {declared} beyond {} present bytes must fail: \
                         iteration={i} master_seed={master}",
                        payload.len()
                    );
                    continue;
                }
                // mutated valid frame, declared length matches the
                // bytes present: no expectation (never panic)
                6..=7 => {
                    let msg = valid_open(&mut rng);
                    let mut payload = msg.encode_to_vec();
                    match rng.below(3) {
                        0 => {
                            let n = rng.below(payload.len() as u64 + 1) as usize;
                            payload.truncate(n);
                        }
                        1 if !payload.is_empty() => {
                            let j = rng.below(payload.len() as u64) as usize;
                            payload[j] ^= 1 << rng.below(8);
                        }
                        _ => {}
                    }
                    frame_bytes(&payload)
                }
                // arbitrary bytes with edge declared lengths
                _ => {
                    let len: u32 = match rng.below(8) {
                        0 => 0,
                        1 => MAX_OPEN_FRAME_PAYLOAD,
                        2 => MAX_OPEN_FRAME_PAYLOAD + 1,
                        3 => u32::MAX,
                        _ => rng.next_u64() as u32,
                    };
                    let mut buf = len.to_le_bytes().to_vec();
                    let payload_len = match rng.below(4) {
                        0 => (len as usize).min(256),                         // exact (bounded)
                        1 => (len as usize).saturating_sub(1).min(256),       // truncated (bounded)
                        2 => (len as usize).min(256) + rng.below(8) as usize, // trailing
                        _ => rng.below(64) as usize,                          // unrelated
                    };
                    buf.extend((0..payload_len).map(|_| rng.byte()));
                    buf
                }
            };

            let declared = u32::from_le_bytes(buf[0..4].try_into().expect("4 length bytes"));
            let mut cur = &buf[..];
            let res = read_open_frame(&mut cur).await;
            if declared > MAX_OPEN_FRAME_PAYLOAD {
                assert!(
                    res.is_err(),
                    "cap not enforced: len={declared} iteration={i} master_seed={master} input={}",
                    show(&buf)
                );
            }
            if res.is_ok() {
                assert!(
                    declared <= MAX_OPEN_FRAME_PAYLOAD,
                    "iteration={i} master_seed={master}"
                );
                // read_u32_le + read_exact consumed exactly 4 + len bytes
                assert_eq!(
                    cur.len(),
                    buf.len() - 4 - declared as usize,
                    "consumed mismatch: iteration={i} master_seed={master} input={}",
                    show(&buf)
                );
            }
        }
        assert!(
            exact_valid > 100,
            "generator went vacuous on exact valid frames: only {exact_valid} in {ITERATIONS} \
             iterations (master_seed={master})"
        );
        assert!(
            truncated > 100,
            "generator went vacuous on truncated frames: only {truncated} in {ITERATIONS} \
             iterations (master_seed={master})"
        );
    }
}
