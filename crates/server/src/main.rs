//! jumar server — edge component.
//!
//! Terminates TLS on the configured sni-mode listeners (one or more
//! wildcard certificates, selected by SNI; unmatched SNI names are refused
//! at the handshake, #73/#83). Listeners route exclusively by the SNI name
//! under the (port, optional hostname) key (#66) — the edge never parses
//! visitor HTTP (#83). The reserved `control` address dispatches to the
//! v4 control channel (HTTP Upgrade with Bearer auth + version negotiation
//! only; identity and routes move into the protobuf control stream, #91)
//! on its configured port; passthrough listeners pipe raw TCP end-to-end.

mod config;
mod edge;
mod edge_log;
mod http;
mod limits;

mod register;
mod state;
mod tls;

use jumar_common::logging::{error, info, sanitize_log_field, warn};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex, Notify, Semaphore};

use config::validate_config;
use edge_log::{EdgeLog, EdgeRejectReason, FLUSH_INTERVAL};
use http::{header, send_401, send_simple, RESP_400, RESP_431};
use jumar_common::control::arbitration::{ArbAction, ArbEvent, Arbitrator, ConnId};
use jumar_common::control::proto::{msg_type, ErrorCode, Liveness, Message};
use jumar_common::control::{frame, machine};
use jumar_common::headers::{read_headers, HeaderReadError};
use jumar_common::prefixed::PrefixedStream;
use jumar_common::{
    format_edge, normalize_hostname, AdmissionPolicy, ListenerMode, RouteKey, ServerConfig,
    CONTROL_PROTOCOL_V4,
};
use limits::{ConnLimiter, FailureTracker, RateLimiter};
use prost::Message as _;
use state::{
    ClientDest, ConnHandle, Dest, DriverMsg, OpenRequest, Owner, Principal, RouteEntry, Shared,
};
use tls::{build_tls_config, spawn_pem_watcher, PendingReload, SniRecorder};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

// ---------------------------------------------------------------------------
// Control channel (v4, #91/#100)
//
// The HTTP Upgrade handshake carries ONLY transport auth (Bearer token)
// and version negotiation (option A1, #91 amendment §2) — all pre-upgrade
// hardening (rate limits, 401/429, auth-failure throttling, header
// deadlines, the global connection cap) is unchanged. Identity moves into
// the Hello message on the control stream; routes arrive as desired-state
// RouteSnapshots. Registration happens at Hello-accept; duplicate owner
// keys go through probe-first arbitration (#91 §5), replacing v3's
// last-one-wins eviction and soft-drain.
// ---------------------------------------------------------------------------

/// Handle a request to the reserved control address: authenticate via
/// Bearer token, negotiate jumar-control-v4, answer 101, then run the v4
/// control channel. Dispatched by SNI (#83), so the handshake header
/// block is read here.
async fn handle_control(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: SocketAddr,
    // #147/#149/#169: the edge permit acquired at accept per the
    // listener's admission policy. Every variant is released only after
    // auth succeeded and the real control permit is secured (the
    // post-auth swap below), so pre-auth handshakes stay globally bounded
    // and unauthenticated peers can never spend authenticated control
    // slots: a Data permit bounds pre-auth work by the data cap; a
    // ControlHandshake permit holds the handshake-phase guards (per-IP
    // cap + global backstop) of a control_only listener.
    permit: edge::EdgePermit,
) {
    // #16: canonicalize (::ffff:a.b.c.d → a.b.c.d) so IPv4 visitors on a
    // dual-stack listener appear as plain IPv4 — in logs.
    let peer = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port()).to_string();
    let ip = peer_addr.ip();
    // #165: deadline for every post-header handshake WRITE — a
    // backpressured peer must not hold the task's permits indefinitely.
    let write_timeout = shared.limits.header_timeout();

    // #83: read the handshake header block here. Same caps as before: one
    // total deadline, 64 KiB, 64 headers.
    let (buf, header_end) =
        match read_headers(&mut tls, shared.limits.header_timeout(), 64 * 1024).await {
            Ok(r) => r,
            Err(HeaderReadError::Deadline) => {
                shared
                    .edge_log
                    .record(EdgeRejectReason::ControlHeaderDeadline, ip);
                return;
            }
            Err(HeaderReadError::TooLarge) => {
                shared
                    .edge_log
                    .record(EdgeRejectReason::ControlHeaderTooLarge, ip);
                let _ = http::write_deadline(&mut tls, RESP_431, write_timeout).await;
                return;
            }
            Err(HeaderReadError::Closed) => return,
            // #208: local misconfiguration (validation rejects
            // overflowing durations at startup) — fail closed.
            Err(HeaderReadError::InvalidTimeout) => return,
        };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    {
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => {
                shared
                    .edge_log
                    .record(EdgeRejectReason::ControlHeaderUnparseable, ip);
                let _ = http::write_deadline(&mut tls, RESP_400, write_timeout).await;
                return;
            }
        }
    }
    let headers = &headers[..];

    // #3: per-IP handshake rate limit, before any auth work.
    if !shared.control_rate.allow(ip) {
        shared
            .edge_log
            .record(EdgeRejectReason::ControlRateLimit, ip);
        send_simple(
            &mut tls,
            "429 Too Many Requests",
            "Retry-After: 60\r\n",
            write_timeout,
        )
        .await;
        return;
    }

    // Protocol version negotiation: v4 only since 0.4.0 (flag day, #91
    // amendment §7) — pre-v4 clients get a clear 400 naming the version
    // the server speaks, not a cryptic handshake failure.
    match header(headers, "upgrade") {
        Some(CONTROL_PROTOCOL_V4) => {}
        other => {
            // #165: fixed response without reflecting the offered value
            // (backpressure permit-hold + log-forging vector), written
            // under the handshake write deadline; the log field is
            // sanitized and capped.
            let _ = http::write_deadline(
                &mut tls,
                http::unsupported_version_response().as_bytes(),
                write_timeout,
            )
            .await;
            shared.edge_log.record_with_detail(
                EdgeRejectReason::UnsupportedVersion,
                ip,
                &format!("{other:?}"),
            );
            return;
        }
    }

    // Authenticate: SHA-256(token) lookup into the principal table (#58).
    // The principal — not the client label — is what ownership binds to.
    let principal = header(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .and_then(|t| shared.principals.get(&jumar_common::token_key(t)).cloned());
    let Some(principal) = principal else {
        // #5: count bad-token failures per source IP; over the threshold
        // the response changes from 401 to 429. Valid tokens are unaffected.
        if shared.auth_failures.record(ip) {
            shared.edge_log.record(EdgeRejectReason::AuthThrottled, ip);
            send_simple(
                &mut tls,
                "429 Too Many Requests",
                "Retry-After: 60\r\n",
                write_timeout,
            )
            .await;
        } else {
            shared.edge_log.record(EdgeRejectReason::AuthFailed, ip);
            send_401(&mut tls, "unauthorized", write_timeout).await;
        }
        return;
    };
    // Auth succeeded: reset the failure counter for this source IP.
    shared.auth_failures.reset(ip);

    // #129/#154: per-principal cap on live control connections — pre-Hello
    // connections count too, so one token cannot park the global slots
    // with connections that never send a Hello (the Hello deadline
    // bounds each one's lifetime; this cap bounds their number). Since
    // #154 this is its own knob, decoupled from max_owners_per_principal.
    let Some(_principal_guard) = shared.try_acquire_principal_conn(
        &principal.id,
        shared.limits.max_control_connections_per_principal,
    ) else {
        // #154/#183: aggregate the rejection; the fixed reason names the
        // principal-cap policy without logging every authenticated attempt.
        shared
            .edge_log
            .record(EdgeRejectReason::PrincipalConnectionLimit, ip);
        send_simple(
            &mut tls,
            "429 Too Many Requests",
            "Retry-After: 60\r\n",
            write_timeout,
        )
        .await;
        return;
    };

    // #70: global backstop on live control connections, across all
    // principals. Fail fast rather than queue behind the cap. The permit
    // is held for the whole connection (binding lives across the driver
    // await below).
    // #147/#149/#169: POST-AUTH SWAP — the control permit is secured
    // FIRST, then the pre-auth permit is released, so the connection
    // never holds neither. On data_capped listeners the data permit moves
    // in here and is released only NOW (pre-auth handshakes stayed
    // bounded by the data cap until this point); on control_only
    // listeners the handshake-phase guards (per-IP cap + global
    // backstop, #169) are released here — unauthenticated peers could
    // never spend authenticated control slots.
    let control_permit = shared.control_semaphore.clone().try_acquire_owned();
    match permit {
        edge::EdgePermit::Data(p) => drop(p),
        edge::EdgePermit::ControlHandshake { per_ip, global } => {
            drop(per_ip);
            drop(global);
        }
    }
    let Ok(_conn_permit) = control_permit else {
        shared
            .edge_log
            .record(EdgeRejectReason::ControlConnectionLimit, ip);
        send_simple(
            &mut tls,
            "429 Too Many Requests",
            "Retry-After: 60\r\n",
            write_timeout,
        )
        .await;
        return;
    };

    // 101: echo the negotiated version so the client can verify it. No
    // route results here anymore — registration moved into the control
    // stream (#91 amendment §2).
    let resp = http::switching_protocols_response(CONTROL_PROTOCOL_V4);
    if !http::write_deadline(&mut tls, resp.as_bytes(), write_timeout).await {
        return;
    }
    info!(
        "control {peer}: principal {} upgraded to {CONTROL_PROTOCOL_V4}",
        principal.id
    );

    // Data plane: yamux over the TLS stream. The client opens exactly one
    // stream — the control stream; the server opens one stream per
    // incoming visitor connection.
    // #190: a client may pipeline its first yamux bytes with the Upgrade
    // request; read_headers can consume them past the terminator, so they
    // are prepended to the stream yamux reads instead of being discarded
    // (the client already does the same for the 101 response, #10).
    let io = PrefixedStream {
        prefix: std::io::Cursor::new(buf[header_end..].to_vec()),
        inner: tls,
    };
    let conn = yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Server);
    drive_control_v4(conn, shared, principal, peer).await;
}

/// The v4 control-connection driver: thin adapter around the sans-I/O
/// machine (#100). Owns the machine, the control-stream write half and
/// the domain state; the reader task turns control-stream bytes into
/// machine events.
struct ControlDriver {
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
    conn_id: ConnId,
    cfg: machine::Config,
    machine: machine::Machine,
    /// Control-stream write half; None until the client opens the stream.
    control_w: Option<tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>>,
    /// Self-targeted feedback events (domain decisions, arbitration
    /// resolutions) — processed at the top of the driver loop.
    pending: VecDeque<machine::Event>,
    /// Registered owner — set only once the owner key is claimed
    /// (Hello-accept or arbitration win). Drives unregistration.
    owner: Option<Arc<Owner>>,
    /// Owner key from the Hello — set in BOTH Hello paths, decoupled from
    /// registration state (#102/#103): a deferred contender knows its key
    /// before it is registered, and cleanup must report its death to the
    /// arbitrator even when it never registered.
    hello_owner: Option<Arc<Owner>>,
    generation: u64,
    hello_seq: u32,
    dest: ClientDest,
    shutdown: Arc<Notify>,
    /// #187: set during cleanup to cancel every visitor pipe using dest.
    visitor_shutdown: watch::Sender<bool>,
    unknown_types: u64,
    /// #115: per-connection cap on logged peer-controlled Result details
    /// (flooding protection — see the ResultReceived arm).
    result_logs: u32,
}

impl ControlDriver {
    /// Feed one event to the machine and drain the resulting actions.
    /// Returns false when the connection must be torn down.
    async fn process(&mut self, event: machine::Event) -> bool {
        let actions = self.machine.handle(event);
        self.drain(actions).await
    }

    /// Drain machine actions: write sends, apply domain actions, push
    /// self-targeted feedback into `pending`, report closes.
    async fn drain(&mut self, actions: Vec<machine::Action>) -> bool {
        for action in actions {
            match action {
                machine::Action::Send { seq, msg } => {
                    let payload = msg.encode();
                    // #104: never emit a frame beyond the protocol cap —
                    // the peer would protocol-error us anyway. This is an
                    // internal-bug guard; acks are bounded by the snapshot
                    // hard cap.
                    if payload.len() > self.cfg.max_frame_payload as usize {
                        warn!(
                            "control {}: outbound {} B frame exceeds the cap — closing (internal error)",
                            self.peer,
                            payload.len()
                        );
                        return false;
                    }
                    // #181: top-bit nonces are arbitration probes. Capture
                    // the owner key before borrowing the write half; regular
                    // machine pings keep their existing schedule timestamps.
                    let probe = match &msg {
                        Message::Ping(l) if l.nonce >> 63 == 1 => {
                            let Some(owner) = &self.owner else {
                                warn!(
                                    "control {}: arbitration probe without a registered owner — closing (internal error)",
                                    self.peer
                                );
                                return false;
                            };
                            Some((l.nonce, owner.key()))
                        }
                        _ => None,
                    };
                    let mut buf = Vec::with_capacity(frame::HEADER_LEN + payload.len());
                    frame::encode_frame(msg.type_id(), seq, &payload, &mut buf);
                    if let Some((nonce, key)) = &probe {
                        let actions =
                            self.shared
                                .arbitrator
                                .lock()
                                .await
                                .handle(ArbEvent::ProbeSending {
                                    key: key.clone(),
                                    conn: self.conn_id,
                                    nonce: *nonce,
                                    now: Instant::now(),
                                });
                        // A delayed write can fail the queue deadline here,
                        // even when no Tick ran while the driver was stalled.
                        self.route_arb_actions(actions).await;
                    }
                    let Some(w) = &mut self.control_w else {
                        warn!("control {}: send before control stream open", self.peer);
                        return false;
                    };
                    // #106: a peer that stops reading exhausts the yamux
                    // send window; poll_write then pends on a waker that
                    // only the connection poll — this same task — can
                    // fire: a permanent deadlock that also stops liveness
                    // ticks and strands the semaphore permit. Bound the
                    // stall by a full liveness timeout, then tear down.
                    match tokio::time::timeout(self.cfg.liveness_timeout, w.write_all(&buf)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            warn!("control {}: control stream write failed: {e}", self.peer);
                            return false;
                        }
                        Err(_) => {
                            warn!(
                                "control {}: control stream write stalled for {:?} (peer not reading) — closing (#106)",
                                self.peer,
                                self.cfg.liveness_timeout
                            );
                            return false;
                        }
                    }
                    if let Some((nonce, key)) = probe {
                        // #181: only a successful write arms the arbitration
                        // deadline and starts the machine's response window.
                        // If the arbitration aborted before/during the write,
                        // these events are no-ops; the already-sequenced Ping
                        // remains a valid ordinary liveness ping, so no seq
                        // gap is introduced.
                        let sent_at = Instant::now();
                        let actions =
                            self.shared
                                .arbitrator
                                .lock()
                                .await
                                .handle(ArbEvent::ProbeSent {
                                    key,
                                    conn: self.conn_id,
                                    nonce,
                                    now: sent_at,
                                });
                        self.route_arb_actions(actions).await;
                        self.pending.push_back(machine::Event::ProbeSent { nonce });
                    }
                }
                machine::Action::Close(reason) => {
                    match &reason {
                        machine::CloseReason::ProtocolError(e) => {
                            warn!("control {}: protocol error: {e}", self.peer)
                        }
                        machine::CloseReason::SeqExhausted => {
                            warn!(
                                "control {}: seq exhausted — farewell sent, closing",
                                self.peer
                            )
                        }
                        machine::CloseReason::Rejected { code, detail } => {
                            warn!(
                                "control {}: rejected ({code:?}): {}",
                                self.peer,
                                sanitize_log_field(detail, 256)
                            )
                        }
                        machine::CloseReason::PeerDead => {
                            warn!("control {}: peer dead (liveness timeout)", self.peer)
                        }
                        machine::CloseReason::WaitExpired => {
                            warn!("control {}: arbitration wait expired", self.peer)
                        }
                        machine::CloseReason::Superseded => {
                            warn!("control {}: superseded by a live connection", self.peer)
                        }
                    }
                    return false;
                }
                machine::Action::HelloReceived {
                    seq,
                    client_id,
                    capabilities: _,
                } => {
                    self.hello_seq = seq;
                    self.on_hello(seq, client_id).await;
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::Action::SnapshotReceived {
                    seq,
                    routes,
                    malformed,
                } => {
                    self.on_snapshot(seq, routes, malformed).await;
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::Action::PongMatched { nonce, at } => {
                    if let Some(owner) = &self.owner {
                        // #110 race 2: the arbitrator compares the Pong's
                        // ARRIVAL time (carried from the reader's frame
                        // timestamp) against the deadline — not the
                        // processing time, which under queue backlog
                        // could purge a live incumbent.
                        let actions = self.shared.arbitrator.lock().await.handle(ArbEvent::Pong {
                            key: owner.key(),
                            conn: self.conn_id,
                            nonce,
                            now: at,
                        });
                        self.route_arb_actions(actions).await;
                    }
                }
                machine::Action::PeerDead => {
                    warn!(
                        "control {}: peer dead (no Pong within {:?})",
                        self.peer, self.cfg.liveness_timeout
                    );
                    return false;
                }
                machine::Action::ResultReceived {
                    code,
                    detail,
                    in_reply_to,
                } => {
                    // #115: peer-controlled detail — sanitized (no log
                    // forging via control chars, no oversized fields) and
                    // rate-limited per connection (no journald flooding).
                    self.result_logs += 1;
                    if self.result_logs <= 8 {
                        warn!(
                            "control {}: Result from client (code {code}, in_reply_to {in_reply_to}): {}",
                            self.peer,
                            sanitize_log_field(&detail, 256)
                        );
                    } else if self.result_logs == 9 {
                        warn!(
                            "control {}: further Result details from this client are not logged (#115)",
                            self.peer
                        );
                    }
                }
                machine::Action::UnknownTypeSkipped { msg_type, seq, len } => {
                    // Rate-limited warn log (#91 amendment §12: metrics
                    // remain a non-goal).
                    self.unknown_types += 1;
                    if self.unknown_types == 1 || self.unknown_types.is_multiple_of(64) {
                        warn!(
                            "control {}: skipped unknown message type {msg_type:#04x} (seq {seq}, {len} B){}",
                            self.peer,
                            if self.unknown_types > 1 {
                                format!(" — {} total", self.unknown_types)
                            } else {
                                String::new()
                            }
                        );
                    }
                }
                // Client-only actions — unreachable on a server machine.
                machine::Action::ReadyForSnapshot
                | machine::Action::SnapshotApplied { .. }
                | machine::Action::WaitExpired => {
                    warn!("control {}: unexpected client-side action", self.peer);
                    return false;
                }
            }
        }
        true
    }

    /// Domain decision for a received Hello: claim the owner key, or start
    /// probe-first arbitration against the live incumbent (#91 §5).
    async fn on_hello(&mut self, seq: u32, client_id: String) {
        let owner = Arc::new(Owner {
            principal: self.principal.id.clone(),
            label: client_id,
        });
        // #102/#103: remember the owner key in BOTH Hello paths — a
        // deferred contender must be registerable on arbitration win and
        // must report its death to the arbitrator on teardown.
        self.hello_owner = Some(owner.clone());
        // Lock order: conns → arbitrator for Hello insertion/registration
        // gates; conns → routes → generations for domain writes. Arbitrator
        // guards are released before route actions or ClaimFinished.
        let mut conns = self.shared.conns.lock().await;
        if let Some(existing) = conns.get(&owner) {
            let incumbent = existing.conn_id;
            info!(
                "control {}: duplicate Hello for owner {}/{} — arbitration vs conn {incumbent}",
                self.peer,
                owner.principal,
                sanitize_log_field(&owner.label, 128)
            );
            let now = Instant::now();
            // #186: keep conns held through DuplicateHello insertion. Dropping
            // it here let a third connection register before the arbitration
            // existed, leaving this driver with a stale incumbent id. The
            // arbitrator guard is released before route_arb_actions re-locks
            // conns for probe revalidation.
            let actions = self
                .shared
                .arbitrator
                .lock()
                .await
                .handle(ArbEvent::DuplicateHello {
                    key: owner.key(),
                    incumbent,
                    contender: self.conn_id,
                    hello_seq: seq,
                    now,
                });
            drop(conns);
            self.route_arb_actions(actions).await;
            return;
        }
        // #186: no conns entry does NOT necessarily mean the key is free —
        // cleanup may have unregistered the incumbent while a contender's
        // claim is still pending. Check while holding conns so a new
        // arbitration cannot be inserted between this check and registration.
        // ClaimFinished is always reported after dropping conns, preserving
        // the conns → arbitrator lock order used here.
        if !self
            .shared
            .arbitrator
            .lock()
            .await
            .registration_allowed(&owner.key())
        {
            drop(conns);
            self.pending.push_back(machine::Event::HelloDecision {
                seq,
                decision: machine::HelloDecision::Reject {
                    code: ErrorCode::OwnerConflict,
                    detail: "arbitration or claim already in progress for this owner".into(),
                },
            });
            return;
        }
        let mut generations = self.shared.generations.lock().await;
        let handle = ConnHandle {
            shutdown: self.shutdown.clone(),
        };
        match register::register_conn(
            &mut conns,
            &mut generations,
            &owner,
            self.conn_id,
            handle,
            self.shared.limits.max_owners_per_principal,
        ) {
            Ok(g) => {
                self.owner = Some(owner.clone());
                self.generation = g;
                info!(
                    "control {}: principal {} label {:?} registered (conn {}, gen {})",
                    self.peer, owner.principal, owner.label, self.conn_id, g
                );
                self.pending.push_back(machine::Event::HelloDecision {
                    seq,
                    decision: machine::HelloDecision::Accept,
                });
            }
            Err(register::RegisterError::OwnerCapExceeded) => {
                warn!(
                    "control {}: principal {} label {:?}: live-owner cap reached -> rejected",
                    self.peer, owner.principal, owner.label
                );
                self.pending.push_back(machine::Event::HelloDecision {
                    seq,
                    decision: machine::HelloDecision::Reject {
                        code: ErrorCode::OwnerCapExceeded,
                        detail: "too many live owners for this principal".into(),
                    },
                });
            }
        }
    }

    /// #110 race 3: the winner purges the arbitration loser and claims
    /// the owner key atomically under ONE lock hold (conns → routes →
    /// generations), so no third Hello can register the freed key
    /// between purge and claim. Runs in the winner's own driver BEFORE
    /// the machine sends the final HelloAck (otherwise the first
    /// snapshots hit the "snapshot before registration" drop).
    /// Returns false when the claim failed; the connection closes and
    /// the client reconnects and re-arbitrates.
    async fn claim_after_arbitration_win(&mut self, incumbent: ConnId) -> bool {
        let Some(owner) = self.hello_owner.clone() else {
            warn!(
                "control {}: arbitration win without a Hello owner key",
                self.peer
            );
            return false;
        };
        let mut conns = self.shared.conns.lock().await;
        let mut routes_map = self.shared.routes.lock().await;
        let mut generations = self.shared.generations.lock().await;
        // conn_id-guarded: a no-op when the incumbent is already gone or
        // a third connection holds the key (the claim below fails then).
        let purged = register::purge_conn(&mut conns, &mut routes_map, &owner, incumbent);
        let handle = ConnHandle {
            shutdown: self.shutdown.clone(),
        };
        let result = register::claim_after_arbitration(
            &mut conns,
            &mut generations,
            &owner,
            self.conn_id,
            handle,
            self.shared.limits.max_owners_per_principal,
        );
        drop(generations);
        drop(routes_map);
        drop(conns);
        if let Some(entry) = purged {
            warn!(
                "control {}: purged conn {incumbent} (owner {}/{}, gen {}) — arbitration loss",
                self.peer, owner.principal, owner.label, entry.generation
            );
            // #23: notify_one stores a permit when no one is waiting, so
            // the signal cannot be lost.
            entry.handle.shutdown.notify_one();
        }
        let claimed = match result {
            Ok(g) => {
                self.owner = Some(owner.clone());
                self.generation = g;
                info!(
                    "control {}: principal {} label {:?} registered after arbitration (conn {}, gen {})",
                    self.peer, owner.principal, owner.label, self.conn_id, g
                );
                true
            }
            Err(register::ClaimError::KeyClaimedElsewhere) => {
                warn!(
                    "control {}: arbitration won but the owner key was claimed by another connection meanwhile — closing to re-arbitrate",
                    self.peer
                );
                false
            }
            Err(register::ClaimError::OwnerCapExceeded) => {
                warn!(
                    "control {}: arbitration won but the live-owner cap was reached meanwhile — closing",
                    self.peer
                );
                false
            }
        };
        // #186: conns/routes/generations are already released. Only now may
        // a no-incumbent Hello pass the registration gate.
        let _ = self
            .shared
            .arbitrator
            .lock()
            .await
            .handle(ArbEvent::ClaimFinished {
                key: owner.key(),
                conn: self.conn_id,
            });
        claimed
    }

    /// Validate + apply a received snapshot (WYSIWYG desired-state
    /// replace, #91 amendment §5), guarded against stale updates from
    /// purged connections (#91 §5).
    async fn on_snapshot(
        &mut self,
        seq: u32,
        routes: Vec<RouteKey>,
        malformed: Vec<machine::RejectedRoute>,
    ) {
        let Some(owner) = self.owner.clone() else {
            // The machine only emits SnapshotReceived after HelloAccept —
            // defensive.
            warn!("control {}: snapshot before registration", self.peer);
            return;
        };
        let policy = register::RoutePolicy {
            allowed_hostnames: self.principal.allowed_hostnames.clone(),
            allowed_tcp_ports: self.principal.allowed_tcp_ports.clone(),
            listener_modes: self.shared.listener_modes.clone(),
            control_only_ports: self.shared.control_only_ports.clone(),
            max_routes: self.shared.limits.max_routes_per_snapshot,
        };
        // Lock order: conns → routes (register.rs contract).
        let conns = self.shared.conns.lock().await;
        let mut routes_map = self.shared.routes.lock().await;
        let (accepted, mut rejected) =
            register::validate_snapshot(&policy, &owner, &routes, &routes_map);
        rejected.extend(malformed);
        let applied = register::apply_snapshot(
            &conns,
            &mut routes_map,
            &owner,
            self.conn_id,
            self.generation,
            &accepted,
            self.dest.clone(),
        );
        drop(routes_map);
        drop(conns);
        if !applied {
            // Stale update from a purged connection — inert (#91 §5). The
            // purge path tears this connection down; drop the update.
            warn!(
                "control {}: stale snapshot seq {seq} from conn {} — inert",
                self.peer, self.conn_id
            );
            return;
        }
        // #133: cap + sanitize the echoed rejected list — the keys and
        // details are peer-controlled and were logged unbounded (up to
        // ~1 MiB per snapshot line, no rate limit). Mirrors the client's
        // 512-byte cap; the count stays in the message.
        let rejected_log = sanitize_log_field(
            &rejected
                .iter()
                .map(|r| format!("{}:{}", format_edge(&r.key), r.detail))
                .collect::<Vec<_>>()
                .join(", "),
            512,
        );
        info!(
            "control {}: principal {} label {:?}: applied snapshot seq {seq} (gen {}): {} accepted, {} rejected: {}",
            self.peer,
            owner.principal,
            owner.label,
            self.generation,
            accepted.len(),
            rejected.len(),
            rejected_log
        );
        self.pending.push_back(machine::Event::SnapshotDecision {
            seq,
            accepted,
            rejected,
        });
    }

    /// Route arbitrator actions: self-targeted ones become pending machine
    /// events, remote ones go through the drivers map, purges apply
    /// domain state directly. Iterative work queue (not recursion): the
    /// Probe arm can report a demonstrable death whose resulting actions
    /// are appended here (#110 race 1).
    async fn route_arb_actions(&mut self, actions: Vec<ArbAction>) {
        let mut queue: std::collections::VecDeque<ArbAction> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                ArbAction::Probe {
                    key,
                    incumbent,
                    nonce,
                } => {
                    // #110 race 1: the incumbent may have died between the
                    // duplicate-Hello read and the arbitration insert — its
                    // Closed event was lost because no arbitration existed
                    // yet. Revalidate against conns, and treat an
                    // undeliverable probe as demonstrable death: report
                    // Closed so the arbitrator resolves immediately instead
                    // of waiting out the full liveness deadline.
                    let incumbent_live = {
                        let conns = self.shared.conns.lock().await;
                        conns.values().any(|e| e.conn_id == incumbent)
                    };
                    let delivered = incumbent_live
                        && self
                            .feed_conn(incumbent, machine::Event::Probe { nonce })
                            .await;
                    if !delivered {
                        let actions =
                            self.shared
                                .arbitrator
                                .lock()
                                .await
                                .handle(ArbEvent::Closed {
                                    key,
                                    conn: incumbent,
                                });
                        // Appended to the work queue — processed iteratively
                        // in this same call (no async recursion).
                        queue.extend(actions);
                    }
                }
                ArbAction::WaitHint {
                    contender,
                    hint_secs,
                    seq,
                } => {
                    self.feed_conn(
                        contender,
                        machine::Event::HelloDecision {
                            seq,
                            decision: machine::HelloDecision::Wait { hint_secs },
                        },
                    )
                    .await;
                }
                ArbAction::SupersedeContender { contender } => {
                    info!(
                        "control {}: arbitration won by incumbent — conn {contender} superseded",
                        self.peer
                    );
                    self.feed_conn(
                        contender,
                        machine::Event::ArbitrationResolved {
                            outcome: machine::ArbitrationOutcome::Superseded,
                        },
                    )
                    .await;
                }
                ArbAction::ProbeDeliveryTimeout {
                    contender,
                    incumbent,
                    nonce,
                } => {
                    warn!(
                        "control {}: probe delivery timed out — contender {contender} rejected, incumbent keeps the owner key (#181)",
                        self.peer
                    );
                    self.feed_conn(incumbent, machine::Event::ProbeAborted { nonce })
                        .await;
                    self.feed_conn(
                        contender,
                        machine::Event::ArbitrationResolved {
                            outcome: machine::ArbitrationOutcome::Superseded,
                        },
                    )
                    .await;
                }
                ArbAction::ContenderWon {
                    key,
                    incumbent,
                    contender,
                } => {
                    info!(
                        "control {}: arbitration lost by incumbent {incumbent} — conn {contender} won",
                        self.peer
                    );
                    // #110 race 3: the WINNER's driver executes purge+claim
                    // atomically under one lock hold (see
                    // claim_after_arbitration_win) — delegated via the
                    // arbitration channel so no third Hello can register
                    // the freed key in between. If the winner is already
                    // gone, the incumbent keeps its registration (the
                    // purge now happens only with a successful claim).
                    let tx = self.shared.drivers.lock().await.get(&contender).cloned();
                    let delivered = tx
                        .map(|tx| tx.send(DriverMsg::ArbitrationWon { incumbent }).is_ok())
                        .unwrap_or(false);
                    if !delivered {
                        // #186: a winner that cannot receive the claim must
                        // not leave the owner key reserved forever.
                        let _ =
                            self.shared
                                .arbitrator
                                .lock()
                                .await
                                .handle(ArbEvent::ClaimFinished {
                                    key,
                                    conn: contender,
                                });
                    }
                }
                ArbAction::RejectThird {
                    contender,
                    seq,
                    code,
                    detail,
                } => {
                    // #175: log the ACTUAL rejection reason — #163 reuses
                    // this action for probe-cooldown rejections, and the
                    // old fixed "third connection mid-arbitration"
                    // message hid the real cause from the server log.
                    warn!(
                        "control {}: conn {contender} Hello rejected ({code:?}): {}",
                        self.peer,
                        sanitize_log_field(&detail, 256)
                    );
                    self.feed_conn(
                        contender,
                        machine::Event::HelloDecision {
                            seq,
                            decision: machine::HelloDecision::Reject { code, detail },
                        },
                    )
                    .await;
                }
                ArbAction::Aborted {
                    key,
                    incumbent,
                    nonce,
                } => {
                    info!(
                        "control {}: arbitration for {}/{} aborted — contender gone, incumbent keeps everything",
                        self.peer,
                        key.principal,
                        sanitize_log_field(&key.client_id, 128)
                    );
                    // Retract both a still-queued probe and an already-sent
                    // probe's outstanding liveness deadline (#181).
                    self.feed_conn(incumbent, machine::Event::ProbeAborted { nonce })
                        .await;
                }
            }
        }
    }

    /// Feed a machine event to a connection: locally (pending) when it is
    /// this driver, remotely through the drivers map otherwise.
    /// Returns false when the target is already gone (#110 race 1: an
    /// undeliverable probe means demonstrable death).
    async fn feed_conn(&mut self, target: ConnId, event: machine::Event) -> bool {
        if target == self.conn_id {
            self.pending.push_back(event);
            return true;
        }
        let tx = self.shared.drivers.lock().await.get(&target).cloned();
        match tx {
            Some(tx) => tx.send(DriverMsg::Event(event)).is_ok(),
            None => false,
        }
    }
}

/// Read control-stream frames and turn them into machine events. Frame-
/// level errors (bad version, oversized frame) become protocol-error
/// closes; EOF/error ends the connection.
fn spawn_control_reader(
    mut rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    tx: mpsc::Sender<DriverMsg>,
    max_frame_payload: u32,
    // #163: the reader records Pong arrivals at the arbitrator at READ
    // time, so a timely Pong cannot lose to a cross-driver tick while
    // still queued in the incumbent's driver channel.
    shared: Arc<Shared>,
    conn_id: ConnId,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // #148/#153: one token bucket over ALL incoming control-channel
        // frames (flat cost 1, burst 64, refill 10/s) — a flooding peer
        // is closed as a protocol error instead of starving the driver's
        // tick/out_rx branches or driving unthrottled snapshot work.
        let mut rate = frame::FrameRateLimit::new();
        loop {
            let mut hdr = [0u8; frame::HEADER_LEN];
            if rd.read_exact(&mut hdr).await.is_err() {
                let _ = tx.send(DriverMsg::ControlStreamEof).await;
                return;
            }
            let h = match frame::decode_header(&hdr, max_frame_payload) {
                Ok(h) => h,
                Err(e) => {
                    let _ = tx.send(DriverMsg::ProtocolError(e.to_string())).await;
                    return;
                }
            };
            if !rate.charge() {
                let _ = tx
                    .send(DriverMsg::ProtocolError(
                        "control frame rate limit exceeded (#148/#153)".to_string(),
                    ))
                    .await;
                return;
            }
            let mut payload = vec![0u8; h.payload_len as usize];
            if rd.read_exact(&mut payload).await.is_err() {
                let _ = tx.send(DriverMsg::ControlStreamEof).await;
                return;
            }
            // #163: record Pong arrivals at the arbitrator at read time
            // (before the frame queues in the driver channel). Decode
            // failure → skip the record; the machine still validates the
            // frame and protocol-errors on malformed payloads.
            if h.msg_type == msg_type::PONG {
                if let Ok(l) = Liveness::decode(payload.as_slice()) {
                    let at = Instant::now();
                    let _ = shared
                        .arbitrator
                        .lock()
                        .await
                        .handle(ArbEvent::PongArrived {
                            conn: conn_id,
                            nonce: l.nonce,
                            at,
                        });
                }
            }
            // #105: bounded channel — a flooding peer backs up here (TCP
            // backpressure) instead of growing the queue without bound.
            if tx
                .send(DriverMsg::Event(machine::Event::Frame {
                    now: Instant::now(),
                    msg_type: h.msg_type,
                    seq: h.seq,
                    payload,
                }))
                .await
                .is_err()
            {
                return;
            }
        }
    })
}

/// Drive one v4 control connection until it ends, then clean up
/// registration, routes and arbitration state.
async fn drive_control_v4(
    mut conn: yamux::Connection<
        tokio_util::compat::Compat<PrefixedStream<tokio_rustls::server::TlsStream<TcpStream>>>,
    >,
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
) {
    let conn_id = shared.next_conn_id();
    let cfg = machine::Config {
        liveness_timeout: shared.limits.liveness_timeout(),
        max_snapshot_routes: u32::try_from(shared.limits.max_routes_per_snapshot)
            .expect("max_routes_per_snapshot is validated to fit u32 (#184)"),
        // #129: a control stream that never receives a Hello is closed
        // after this deadline (pre-Hello connections must not hold their
        // permits indefinitely).
        hello_timeout: shared.limits.header_timeout(),
        ..machine::Config::default()
    };
    let (out_tx, mut out_rx) = mpsc::channel::<OpenRequest>(64);
    // #13: bounds concurrent request streams on this connection.
    let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client));
    // #201: per-source stream budget within this connection — a few
    // addresses holding idle streams cannot starve the client's other
    // routes (round-5 M1).
    let ip_streams = Arc::new(limits::IpStreamBudget::new(
        shared.limits.max_streams_per_ip_per_client,
    ));
    // #105: reader events (floodable, payload-bearing) go through a BOUNDED
    // channel — a flooding peer backs up against TCP instead of growing
    // memory without bound. Arbitration feedback (tiny, and since #163
    // rate-limited by the arbitrator's per-owner-key probe cooldown:
    // ≤1 probe per owner key per liveness timeout) goes through the
    // unbounded drivers-map channel, so it is never dropped or blocked
    // behind a flood — dropping a probe could unfairly purge a live
    // incumbent, and a blocked cross-driver send could deadlock two
    // flooded drivers. (Before #163 the cooldown did not exist and this
    // channel WAS floodable via contender churn — see #163.)
    let (driver_tx, mut driver_rx) = mpsc::channel::<DriverMsg>(32);
    let (arb_tx, mut arb_rx) = mpsc::unbounded_channel::<DriverMsg>();
    shared.drivers.lock().await.insert(conn_id, arb_tx);
    // #187: watch (not Notify) retains the terminal value for visitor tasks
    // that subscribed just before cleanup or inherit a cloned route dest.
    let (visitor_shutdown, _) = watch::channel(false);

    let mut driver = ControlDriver {
        shared: shared.clone(),
        principal,
        peer: peer.clone(),
        conn_id,
        cfg: cfg.clone(),
        machine: machine::Machine::new_server(cfg.clone(), Instant::now()),
        control_w: None,
        pending: VecDeque::new(),
        owner: None,
        hello_owner: None,
        generation: 0,
        hello_seq: 0,
        dest: ClientDest {
            open: out_tx,
            streams: streams.clone(),
            ip_streams: ip_streams.clone(),
            visitor_shutdown: visitor_shutdown.clone(),
        },
        shutdown: Arc::new(Notify::new()),
        visitor_shutdown,
        unknown_types: 0,
        result_logs: 0,
    };

    // #150: bounded queue for stream-open requests. Timed-out visitors
    // leave their OpenRequest behind (the oneshot receiver is dropped),
    // so without a cap a slow driver plus visitor churn accumulates
    // entries without bound. The cap equals the per-client stream limit:
    // every queued request corresponds to a visitor holding a stream
    // permit, so legitimate load never reaches it.
    let max_pending_out = shared.limits.max_streams_per_client;
    let mut pending_out: VecDeque<OpenRequest> = VecDeque::new();
    let mut reader: Option<tokio::task::JoinHandle<()>> = None;
    // A connected client that never opens its control stream must not
    // hold the connection (and its semaphore permit) forever.
    let control_deadline = tokio::time::sleep(shared.limits.header_timeout());
    tokio::pin!(control_deadline);
    let mut tick = tokio::time::interval(Duration::from_millis(500));

    let reason: String = 'drive: loop {
        // Process self-targeted feedback first.
        while let Some(ev) = driver.pending.pop_front() {
            // #110: an ArbitrationResolved::Accept event only enters
            // pending AFTER the winner's purge+claim succeeded (arb_rx
            // arm), so the claim-before-HelloAck invariant holds here.
            if !driver.process(ev).await {
                break 'drive "machine closed the connection".to_string();
            }
        }
        tokio::select! {
            biased;
            _ = driver.shutdown.notified() => {
                break 'drive "purged by arbitration or liveness".to_string();
            }
            _ = &mut control_deadline, if driver.control_w.is_none() => {
                break 'drive "client never opened the control stream".to_string();
            }
            // #110 race 2: channel messages are drained BEFORE the tick
            // fires (biased select) — a Pong that already arrived must be
            // processed before the tick can expire the arbitration it
            // answers. Deadline expiry only matters for dead incumbents,
            // whose drivers are not flooded and keep ticking.
            msg = arb_rx.recv() => {
                // #105: arbitration feedback channel — tiny, rate-limited
                // messages that must not queue behind a reader flood.
                match msg {
                    Some(DriverMsg::Event(ev)) => driver.pending.push_back(ev),
                    Some(DriverMsg::ArbitrationWon { incumbent }) => {
                        // #110 race 3: purge the loser and claim the owner
                        // key atomically under one lock hold, BEFORE the
                        // machine sends the final HelloAck.
                        if !driver.claim_after_arbitration_win(incumbent).await {
                            break 'drive "arbitration win: purge+claim failed".to_string();
                        }
                        driver.pending.push_back(machine::Event::ArbitrationResolved {
                            outcome: machine::ArbitrationOutcome::Accept,
                        });
                    }
                    Some(_) => {
                        warn!("control {peer}: unexpected message on the arbitration channel")
                    }
                    None => break 'drive "arbitration channel closed".to_string(),
                }
            }
            msg = driver_rx.recv() => {
                match msg {
                    Some(DriverMsg::Event(ev)) => driver.pending.push_back(ev),
                    Some(DriverMsg::ArbitrationWon { .. }) => {
                        warn!("control {peer}: ArbitrationWon on the reader channel — unexpected")
                    }
                    Some(DriverMsg::ControlStreamEof) => {
                        break 'drive "control stream closed".to_string();
                    }
                    Some(DriverMsg::ProtocolError(e)) => {
                        warn!("control {peer}: frame error: {e}");
                        break 'drive format!("frame error: {e}");
                    }
                    None => break 'drive "driver channel closed".to_string(),
                }
            }
            _ = tick.tick(), if driver.control_w.is_some() => {
                let now = Instant::now();
                driver.pending.push_back(machine::Event::Tick { now });
                let actions = shared.arbitrator.lock().await.handle(ArbEvent::Tick { now });
                driver.route_arb_actions(actions).await;
            }
            req = out_rx.recv() => {
                match req {
                    Some(r) => {
                        // #150: at the cap, fail the OLDEST waiter
                        // promptly (the send fails silently if that
                        // visitor already timed out and left) and take
                        // the new request — the queue stays bounded.
                        if pending_out.len() >= max_pending_out {
                            if let Some(stale) = pending_out.pop_front() {
                                let _ = stale.send(Err(std::io::Error::other(
                                    "stream open queue full (#150)",
                                )));
                            }
                        }
                        pending_out.push_back(r);
                    }
                    None => break 'drive "edge channel closed".to_string(),
                }
            }
            item = futures::future::poll_fn(|cx| {
                if !pending_out.is_empty() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            let r = pending_out.pop_front().expect("non-empty");
                            let _ = r.send(Ok(s));
                        }
                        Poll::Ready(Err(e)) => {
                            let r = pending_out.pop_front().expect("non-empty");
                            let _ = r.send(Err(std::io::Error::other(e)));
                        }
                        Poll::Pending => {}
                    }
                }
                conn.poll_next_inbound(cx)
            }) => {
                match item {
                    Some(Ok(stream)) => {
                        if driver.control_w.is_some() {
                            // v4 invariant: exactly ONE client-opened
                            // stream (the control stream), #91 amendment §3.
                            warn!("control {peer}: client opened a second stream — protocol error");
                            break 'drive "second client-opened stream".to_string();
                        }
                        let (rd, wr) = tokio::io::split(stream.compat());
                        driver.control_w = Some(wr);
                        // #129: the Hello deadline starts when the control
                        // stream opens — until then the client may still
                        // be setting up, and the accept-time deadline
                        // covered that phase.
                        driver.machine.arm_hello_deadline(Instant::now());
                        reader = Some(spawn_control_reader(
                            rd,
                            driver_tx.clone(),
                            cfg.max_frame_payload,
                            shared.clone(),
                            conn_id,
                        ));
                        info!("control {peer}: control stream open (conn {conn_id})");
                    }
                    Some(Err(e)) => break 'drive format!("connection error: {e}"),
                    None => break 'drive "connection closed by peer".to_string(),
                }
            }
        }
    };

    // #187: cancel visitor pipes BEFORE the graceful control close. Their
    // accept tasks then return and release stream/data permits even when
    // stream_idle_timeout_secs=0. The watch value remains true for late
    // subscribers holding a cloned destination.
    driver.visitor_shutdown.send_replace(true);

    // Flush + graceful close: frames written just before the close
    // (e.g. a SUPERSEDED Result) must reach the socket before the
    // connection is dropped — otherwise the peer sees only an abrupt
    // TCP/TLS close and never learns why. poll_close then performs the
    // yamux closing handshake and the TLS close_notify.
    let flush = async {
        while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
    };
    let _ = tokio::time::timeout(Duration::from_millis(300), flush).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        futures::future::poll_fn(|cx| conn.poll_close(cx)),
    )
    .await;

    // ── cleanup ────────────────────────────────────────────────────────
    shared.drivers.lock().await.remove(&conn_id);
    if let Some(r) = reader {
        r.abort();
    }
    let owner = driver.owner.clone();
    if let Some(owner) = owner {
        // Lock order: conns → routes (register.rs contract).
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        let removed = register::unregister_if_current(&mut conns, &mut routes_map, &owner, conn_id);
        drop(routes_map);
        drop(conns);
        warn!(
            "control {peer}: principal {} label {:?} disconnected ({reason}), routes removed: {removed}",
            owner.principal, owner.label
        );
    } else {
        warn!("control {peer}: connection ended before registration ({reason})");
    }
    // #103: report the death to the arbitrator whenever this connection
    // ever sent a Hello — a deferred contender's death must ABORT the
    // arbitration (incumbent keeps everything), not leave it running to
    // the deadline, where it would purge a possibly-live incumbent.
    if let Some(owner) = driver.hello_owner.clone() {
        let actions = shared.arbitrator.lock().await.handle(ArbEvent::Closed {
            key: owner.key(),
            conn: conn_id,
        });
        driver.route_arb_actions(actions).await;
    }

    // #109/#186: bound the generations map — prune the entry when no live
    // connection and no arbitration/claim can reference the owner key. Use
    // hello_owner (set on BOTH Hello paths), so a deferred winner that dies
    // before registration also prunes after releasing its claim reservation.
    // The arbitrator guard is dropped before conns → generations is taken.
    if let Some(owner) = driver.hello_owner.clone() {
        let arbitration_in_progress = shared.arbitrator.lock().await.in_progress(&owner.key());
        let conns = shared.conns.lock().await;
        let mut generations = shared.generations.lock().await;
        if register::prune_generation_if_idle(
            &conns,
            &mut generations,
            &owner,
            arbitration_in_progress,
        ) {
            info!(
                "control {peer}: pruned idle generation entry for {}/{} (#109)",
                owner.principal, owner.label
            );
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — needed by the TLS stack
    // and by ureq for the self-update download (#38).
    // Must be installed before any TLS use, including the flags below.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let path = match jumar_common::startup::parse_arg(
        "jumar-server",
        std::env::args().nth(1),
        std::env::args().nth(2),
        "server.toml",
    ) {
        jumar_common::startup::Action::Exit => return,
        jumar_common::startup::Action::ExitFailure => std::process::exit(1),
        jumar_common::startup::Action::Config(p) => p,
    };
    let config: ServerConfig = jumar_common::startup::load_config(&path).unwrap_or_else(|e| {
        // #76: pre-init — no logging subscriber yet, error! would be dropped.
        eprintln!("{e}");
        std::process::exit(1);
    });
    if let Err(e) = validate_config(&config) {
        // #76: pre-init, see above.
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    }

    // #4: structured logging — installed once the config is known.
    jumar_common::logging::init(&config.log);
    // #84: first log line — build info, so a stale binary is obvious in
    // logs and test output. The JUMAR_GIT_* vars come from this crate's
    // build.rs (env! only sees the compiling crate's variables).
    jumar_common::build_info::log_build_info(
        env!("CARGO_PKG_NAME"),
        env!("JUMAR_GIT_COMMIT"),
        env!("JUMAR_GIT_COMMITTED_AT"),
        env!("JUMAR_GIT_DIRTY"),
    );
    // #77: the config holds plaintext tokens — warn if it is readable
    // by group/others (after init; pre-init warn! is dropped).
    jumar_common::startup::warn_if_config_exposed(&path);

    // #25/#35: graceful shutdown on SIGTERM/SIGINT — installed early,
    // before the certificate retry loop, so docker stop does not wait out the
    // SIGKILL grace period even while certificates are still loading.
    // Exiting directly is fine: the routing table is in-memory and
    // clients re-register on reconnect.
    #[cfg(unix)]
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("cannot install SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("cannot install SIGINT handler");
        tokio::select! {
            _ = term.recv() => info!("SIGTERM received, shutting down"),
            _ = int.recv() => info!("SIGINT received, shutting down"),
        }
        std::process::exit(0);
    });

    // Certificate files may not be readable yet at startup (freshly mounted
    // volume, an external ACME client mid-renewal); retry with backoff
    // before giving up.
    let mut tls_config = None;
    let mut pending_reloads: Vec<PendingReload> = Vec::new();
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok((c, reloads)) => {
                tls_config = Some(c);
                pending_reloads = reloads;
                break;
            }
            Err(e) => {
                warn!("cannot load certificates (attempt {attempt}/30): {e}");
                tokio::time::sleep(wait).await;
                wait = std::cmp::min(wait * 2, Duration::from_secs(60));
            }
        }
    }
    let tls_config = tls_config.unwrap_or_else(|| std::process::exit(1));
    // #55: watch PEM certificate files so externally renewed certificates
    // are picked up without a restart. #82/C8: supervise the handle — the
    // watcher loop never exits normally, so any exit means reloads stopped
    // (e.g. a panic) and must be logged, not swallowed.
    if let Some(handle) = spawn_pem_watcher(pending_reloads) {
        tokio::spawn(async move {
            match handle.await {
                Ok(()) => warn!("tls: PEM watcher exited — certificate reloads stopped"),
                Err(e) => warn!("tls: PEM watcher failed: {e} — certificate reloads stopped"),
            }
        });
    }

    // #66: the control route is preseeded under its (port, hostname) key —
    // exactly one route, on its configured sni-mode port. Lookups on
    // other ports or modes simply miss it (structural, no special-casing).
    let control_host = normalize_hostname(
        config
            .control
            .hostname
            .as_deref()
            .expect("control hostname validated at startup"),
    );
    let control_key = RouteKey {
        port: config.control.port,
        hostname: Some(control_host),
    };
    let mut routes = HashMap::new();
    routes.insert(
        control_key.clone(),
        RouteEntry {
            owner: None, // internal control route — unclaimable by clients
            dest: Dest::Control,
        },
    );
    let limits = config.limits.clone();
    // #58: token → principal lookup table, keyed by SHA-256(token) so raw
    // tokens never appear in map keys or debug output. The principal id is
    // the rule's explicit `id`, defaulting to its array position (do not
    // reorder [[auth]] rules across a config reload).
    let mut principals = HashMap::new();
    for (i, rule) in config.auth.iter().enumerate() {
        principals.insert(
            jumar_common::token_key(&rule.token),
            Principal {
                id: jumar_common::principal_id(rule, i),
                allowed_hostnames: rule.allowed_hostnames.clone(),
                allowed_tcp_ports: rule.allowed_tcp_ports.clone(),
            },
        );
    }
    // #62: port → listener mode, for registration-time allowlist checks.
    let listener_modes: HashMap<u16, ListenerMode> =
        config.listeners.iter().map(|l| (l.port, l.mode)).collect();
    // #174: ports whose admission is control_only — routes on them are
    // rejected at snapshot validation (port_not_routable).
    let control_only_ports: std::collections::HashSet<u16> = config
        .listeners
        .iter()
        .filter(|l| l.admission == AdmissionPolicy::ControlOnly)
        .map(|l| l.port)
        .collect();
    let control_cfg = machine::Config {
        liveness_timeout: limits.liveness_timeout(),
        ..machine::Config::default()
    };
    let shared = Arc::new(Shared {
        routes: Mutex::new(routes),
        principals,
        listener_modes,
        control_only_ports,
        conns: Mutex::new(HashMap::new()),
        generations: Mutex::new(HashMap::new()),
        drivers: Mutex::new(HashMap::new()),
        arbitrator: Mutex::new(Arbitrator::new(&control_cfg)),
        next_conn_id: AtomicU64::new(1),
        control_semaphore: Arc::new(Semaphore::new(limits.max_control_connections)),
        data_semaphore: Arc::new(Semaphore::new(limits.max_data_connections)),
        handshake_semaphore: Arc::new(Semaphore::new(limits.max_control_handshakes)),
        principal_conns: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
        conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip)),
        conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
        control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
        auth_failures: FailureTracker::new(limits.auth_fail_threshold, limits.auth_fail_window()),
        edge_log: Arc::new(EdgeLog::default()),
        limits,
    });

    // #183: one timer for all fixed-reason edge rejection summaries. The
    // task owns only the aggregator, not Shared, and flushes final partial
    // windows even when the flood stops.
    let edge_log = shared.edge_log.clone();
    tokio::spawn(async move {
        let mut tick =
            tokio::time::interval_at(tokio::time::Instant::now() + FLUSH_INTERVAL, FLUSH_INTERVAL);
        loop {
            tick.tick().await;
            edge_log.flush();
        }
    });

    info!("jumar-server");
    for l in &config.listeners {
        info!(
            "  listen   : {} ({}, admission {})",
            l.bind_addr(),
            l.mode.as_str(),
            l.admission.as_str()
        );
    }
    info!(
        "  control  : {} (sni-mode listener)",
        format_edge(&control_key)
    );
    for c in &config.certificates {
        info!(
            "  cert     : {} ({})",
            c.zone,
            c.cert_file.as_deref().unwrap_or("?")
        );
    }
    info!("  auth     : {} rule(s)", config.auth.len());

    // Kept as Arc<ServerConfig> (not a prebuilt acceptor): each connection
    // clones the config to wrap the cert resolver with an SniRecorder, so a
    // failed handshake can be logged with the requested SNI (see tls.rs).
    let tls_config = Arc::new(tls_config);

    // #62: one accept loop per configured listener, each dispatching by
    // its fixed mode. Bind failures are fatal (fail fast).
    for l in &config.listeners {
        let addr = l.bind_addr();
        let tcp = TcpListener::bind(&addr).await.unwrap_or_else(|e| {
            error!("cannot bind {addr}: {e}");
            std::process::exit(1);
        });
        let shared = shared.clone();
        let tls_config = tls_config.clone();
        let mode = l.mode;
        let port = l.port;
        let admission = l.admission;
        // #169: per-listener handshake-phase per-IP limiter — used only
        // by control_only admission (data_capped listeners bound pre-auth
        // work by the data cap instead, #147).
        let handshake_limiter = Arc::new(ConnLimiter::new(l.max_handshakes_per_ip));
        tokio::spawn(async move {
            accept_loop(
                tcp,
                mode,
                port,
                admission,
                handshake_limiter,
                shared,
                tls_config,
            )
            .await;
        });
    }

    info!("listening.");

    // The accept loops run in their own tasks; park forever. SIGTERM/SIGINT
    // exit directly (#25).
    std::future::pending::<()>().await;
}

/// #87: delay before retrying a failed accept — 10 ms, doubling with each
/// consecutive failure up to a 1 s cap, so a persistent error (EMFILE: fd
/// exhaustion) cannot spin the loop at 100% CPU and flood the logs.
/// Reset by the next successful accept.
fn accept_retry_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(7);
    Duration::from_millis(10u64 << shift).min(Duration::from_secs(1))
}

/// Accept loop for one configured listener (#62). Applies the per-IP
/// connection limits before any protocol work, then dispatches by mode.
/// The global permit is acquired once at accept per the listener's
/// admission policy (#147/#149/#169).
async fn accept_loop(
    listener: TcpListener,
    mode: ListenerMode,
    port: u16,
    admission: AdmissionPolicy,
    handshake_limiter: Arc<ConnLimiter>,
    shared: Arc<Shared>,
    tls_config: Arc<rustls::ServerConfig>,
) {
    let mut accept_errors = 0u32;
    // #97: with several listeners configured (#62), the failing one must
    // be identifiable in the accept-failed warning below.
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                accept_errors = 0;
                let ip = peer_addr.ip();
                // #3: connection-rate limit per source IP — before TLS, the
                // most expensive part. Excess connections are dropped.
                if !shared.conn_rate.allow(ip) {
                    shared.edge_log.record(EdgeRejectReason::ConnectionRate, ip);
                    continue;
                }
                // #13: concurrent connection limit per source IP. The guard
                // lives as long as the connection task.
                let Some(guard) = shared.conn_limiter.try_acquire(ip) else {
                    shared
                        .edge_log
                        .record(EdgeRejectReason::ConnectionLimit, ip);
                    continue;
                };
                // #125/#147/#149/#169: global cap on live edge connections,
                // decided once at accept from the listener's admission
                // policy — visitors from many source IPs (or IPv6 /64s)
                // must not accumulate tasks/sockets without bound.
                // Data-capped listeners acquire the data permit, which
                // also bounds pre-auth control handshakes (#147).
                // Control_only listeners acquire handshake-phase guards
                // instead — a per-IP handshake cap plus the global
                // handshake backstop (#169) — and the real control permit
                // is taken only post-auth in handle_control, so
                // unauthenticated peers can never spend authenticated
                // control slots.
                let permit = match admission {
                    AdmissionPolicy::DataCapped => {
                        let Ok(p) = shared.data_semaphore.clone().try_acquire_owned() else {
                            shared
                                .edge_log
                                .record(EdgeRejectReason::DataConnectionLimit, ip);
                            continue;
                        };
                        edge::EdgePermit::Data(p)
                    }
                    AdmissionPolicy::ControlOnly => {
                        let Some(per_ip) = handshake_limiter.try_acquire(ip) else {
                            shared
                                .edge_log
                                .record(EdgeRejectReason::HandshakePerIpLimit, ip);
                            continue;
                        };
                        let Ok(global) = shared.handshake_semaphore.clone().try_acquire_owned()
                        else {
                            shared
                                .edge_log
                                .record(EdgeRejectReason::HandshakeGlobalLimit, ip);
                            continue;
                        };
                        edge::EdgePermit::ControlHandshake { per_ip, global }
                    }
                };
                // TCP keepalive so silently dead control/data connections
                // are noticed (issue #8). Best effort.
                let keepalive = socket2::TcpKeepalive::new()
                    .with_time(Duration::from_secs(60))
                    .with_interval(Duration::from_secs(15));
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let tls_config = tls_config.clone();
                let shared = shared.clone();
                let handshake_timeout = shared.limits.tls_handshake_timeout();
                tokio::spawn(async move {
                    let _guard = guard;
                    if mode == ListenerMode::Passthrough {
                        // Passthrough never dispatches to the control route
                        // (the control key carries a hostname), so the data
                        // permit is held for the whole connection here.
                        // Config validation rejects control_only on
                        // passthrough listeners; defend anyway.
                        match permit {
                            edge::EdgePermit::Data(p) => {
                                let _data_permit = p;
                                edge::handle_passthrough(stream, shared, peer_addr, port).await;
                            }
                            edge::EdgePermit::ControlHandshake { .. } => {
                                shared
                                    .edge_log
                                    .record(EdgeRejectReason::ControlOnlyMisconfiguration, ip);
                            }
                        }
                        return;
                    }
                    // Per-connection acceptor: clone the shared config and
                    // wrap the cert resolver so the requested SNI is recorded
                    // for the bounded aggregate failure summary below
                    // (normalized hostname; see SniRecorder in tls.rs).
                    let (recorder, sni_log) = SniRecorder::new(tls_config.cert_resolver.clone());
                    let mut conn_config = (*tls_config).clone();
                    conn_config.cert_resolver = Arc::new(recorder);
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(conn_config));
                    // #13: deadline for the TLS handshake itself.
                    let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(_e)) => {
                            shared.edge_log.record_with_detail(
                                EdgeRejectReason::TlsHandshakeFailed,
                                ip,
                                &sni_log.get().to_string(),
                            );
                            return;
                        }
                        Err(_) => {
                            shared.edge_log.record_with_detail(
                                EdgeRejectReason::TlsHandshakeTimeout,
                                ip,
                                &sni_log.get().to_string(),
                            );
                            return;
                        }
                    };
                    // #83: single TLS-terminating mode — SNI routing, no
                    // visitor HTTP parsing on data routes.
                    // #147/#149: the permit moves into handle_sni, which
                    // passes it to handle_control on the control dispatch
                    // (released there only post-auth) or holds it for the
                    // whole stream lifetime on visitor routes.
                    edge::handle_sni(tls, shared, peer_addr, port, permit).await;
                });
            }
            Err(e) => {
                // #87: backoff instead of an instant retry (see
                // accept_retry_delay); transient errors cost one small
                // sleep, persistent ones back off to the cap.
                accept_errors = accept_errors.saturating_add(1);
                let delay = accept_retry_delay(accept_errors);
                warn!("accept on {local} failed: {e}; retrying in {delay:?}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_retry_delay_starts_small_and_doubles() {
        assert_eq!(accept_retry_delay(1), Duration::from_millis(10));
        assert_eq!(accept_retry_delay(2), Duration::from_millis(20));
        assert_eq!(accept_retry_delay(3), Duration::from_millis(40));
    }

    #[test]
    fn accept_retry_delay_caps_at_one_second() {
        assert_eq!(accept_retry_delay(7), Duration::from_millis(640));
        assert_eq!(accept_retry_delay(8), Duration::from_secs(1));
        assert_eq!(accept_retry_delay(100), Duration::from_secs(1));
        // No overflow panic on absurd counts.
        assert_eq!(accept_retry_delay(u32::MAX), Duration::from_secs(1));
    }

    #[test]
    fn accept_retry_delay_handles_zero() {
        // Defensive: never called with 0, but must not panic or underflow.
        assert_eq!(accept_retry_delay(0), Duration::from_millis(10));
    }
}
