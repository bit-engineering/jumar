//! The drive loop: wiring of the reader task, the channels, the
//! arbitration feedback and the yamux connection into one select!, plus
//! the teardown (visitor cancel, flush, graceful close, registry
//! cleanup). Domain state lives in [`super::domain`], the stream-open
//! queue in [`super::outbound`].

use jumar_common::logging::{info, warn};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::domain::{ControlDriver, ControlStream, ServerTeardown};
use super::outbound::OutboundOpener;
use crate::arbitration::{ConnId, TellEvent};
use crate::state::{ArbMsg, ClientDest, OpenRequest, Principal, ReaderMsg, Shared};
use jumar_common::control::proto::{msg_type, Liveness};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::prefixed::PrefixedStream;
use prost::Message as _;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Server read-time hook: records Pong arrivals when the frame is
/// read, before it queues in the driver channel, so a timely Pong
/// cannot lose to a deadline tick that overtakes its channel delivery.
/// Two records, in order. First the shared read-time map — written
/// SYNCHRONOUSLY, before any await, so the record exists even when the
/// mailbox send below blocks (full mailbox) or lands on another worker
/// after the actor's drain; the arbitrator and this driver reconcile
/// it before expiring a probe or ping. Then the fire-and-forget
/// mailbox `tell` — no round-trip await on the read path; mailbox FIFO
/// orders this record before the driver-processed Pong that depends on
/// it, and the arbitrator consumes the map entry once the tell is
/// processed.
/// The timestamp is the reader's read-completion stamp (passed in),
/// not a fresh now() — a post-hook stamp could post-date a probe
/// start and defeat the pre-transmission Pong guard.
pub(super) struct PongHook {
    pub(super) shared: Arc<Shared>,
    pub(super) conn_id: ConnId,
}

impl channel::ReadHook for PongHook {
    async fn on_read(&mut self, msg_type: u8, payload: &[u8], at: Instant) {
        // Decode failure → skip the record; the machine still validates
        // the frame and protocol-errors on malformed payloads.
        if msg_type == msg_type::PONG {
            if let Ok(l) = Liveness::decode(payload) {
                self.shared
                    .arbiter
                    .arrivals()
                    .record(self.conn_id, l.nonce, at);
                self.shared
                    .arbiter
                    .tell(TellEvent::PongArrived {
                        conn: self.conn_id,
                        nonce: l.nonce,
                        at,
                    })
                    .await;
            }
        }
    }
}

/// The server's frame→event constructor for the generic sink.
pub(super) fn server_event(frame: channel::InboundFrame) -> machine::ServerEvent {
    machine::ServerEvent::Frame {
        now: frame.at,
        msg_type: frame.msg_type,
        seq: frame.seq,
        payload: frame.payload,
    }
}

pub(super) fn spawn_control_reader(
    rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    tx: mpsc::Sender<ReaderMsg>,
    max_frame_payload: u32,
    shared: Arc<Shared>,
    conn_id: ConnId,
) -> tokio::task::JoinHandle<()> {
    channel::spawn_reader(
        rd,
        max_frame_payload,
        channel::ChannelSink::new(tx, server_event, PongHook { shared, conn_id }),
    )
}

/// Queue one reader message into the driver's pending queue; terminal
/// messages (EOF, protocol error) return the teardown reason. Shared by
/// the select arm and the top-of-loop drain so both queue reader events
/// identically.
fn queue_reader_msg(
    driver: &mut ControlDriver,
    msg: ReaderMsg,
    peer: &str,
) -> Result<(), ServerTeardown> {
    match msg {
        ReaderMsg::Event(ev) => {
            driver.pending.push_back(ev);
            Ok(())
        }
        ReaderMsg::Eof(cause) => {
            // The typed io cause travels in the teardown's `source`;
            // the final log line renders the chain via error_chain.
            Err(Teardown::ControlStreamClosed {
                source: cause.map(|e| Box::new(e) as jumar_common::BoxError),
            }
            .into())
        }
        ReaderMsg::ProtocolError(e) => {
            warn!("control {peer}: frame error: {e}");
            Err(Teardown::FrameError(e.to_string()).into())
        }
    }
}

/// Drive one v4 control connection until it ends, then clean up
/// registration, routes and arbitration state.
pub(crate) async fn drive_control_v4(
    mut conn: ServerConn,
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
    // ONE total pre-auth deadline, started at accept — TLS, headers,
    // control-stream open and the Hello wait all share it (LIMITS.md),
    // so a slowloris drip cannot restart the budget per phase.
    pre_auth_deadline: tokio::time::Instant,
    // The authenticated budget (conn guard + principal guard + control
    // permit) is held for the driver lifetime — as a parameter, not a
    // caller convention: driving without it does not compile. A
    // connection that never COMPLETED registration (never sent a
    // Hello, or sent one but lost/timed out of registration) holds no
    // registry entry, so its permits are released BEFORE the graceful
    // close and cleanup (see the drop at the end) — such a client must
    // not hold a control permit through the close-drain + close +
    // cleanup round-trips. Registered connections keep the budget
    // through teardown.
    authed: crate::admission::AuthedBudget,
    // The yamux max_num_streams set on this connection by the handshake
    // (same budget call) — the open guard's transport cap.
    transport_cap: usize,
) {
    let conn_id = shared.next_conn_id();
    let (out_tx, mut out_rx) = mpsc::channel::<OpenRequest>(64);
    // reader events (floodable, payload-bearing) go through a BOUNDED
    // channel — a flooding peer backs up against TCP instead of growing
    // memory without bound. Arbitration feedback (tiny, and since
    // rate-limited by the arbitrator's per-owner-key probe cooldown:
    // ≤1 probe per owner key per liveness timeout) goes through the
    // unbounded arbitration channel, so it is never dropped or blocked
    // behind a flood — dropping a probe could unfairly purge a live
    // incumbent, and a blocked cross-driver send could deadlock two
    // flooded drivers.
    // The channel is registered with the arbiter actor, which owns the
    // connection routing. Registration happens before this driver can
    // become an arbitration target
    // (mailbox FIFO orders it before any later event naming conn_id).
    let (driver_tx, mut driver_rx) = mpsc::channel::<ReaderMsg>(32);
    let (arb_tx, mut arb_rx) = mpsc::unbounded_channel::<ArbMsg>();
    // Registration shares the ONE pre-auth deadline: a full arbiter
    // mailbox must not hold the admission permits past it unbounded.
    // A cancelled send enqueues nothing, so on expiry this connection
    // never became an arbitration target and teardown's deregister is
    // a no-op (if the send did complete at the boundary, the FIFO
    // deregister removes it).
    let registered = tokio::time::timeout_at(
        pre_auth_deadline,
        shared.arbiter.register_conn(conn_id, arb_tx),
    )
    .await
    .is_ok();

    let dest = ClientDest::new(&shared, out_tx);
    // bounded queue for stream-open requests plus the transport-cap
    // guard (see [`OutboundOpener`]). The queue cap equals the
    // per-client stream limit: every queued request corresponds to a
    // visitor holding a stream permit, so legitimate load never reaches
    // it. The guard reads the edge's drop reports and shares the
    // data-pause gate with this connection's visitor pipes.
    let mut opener = OutboundOpener::new(
        shared.limits.max_streams_per_client(),
        transport_cap,
        dest.stream_drops.clone(),
        dest.data_pause.clone(),
    );
    let mut driver = ControlDriver::new(
        shared.clone(),
        principal,
        peer.clone(),
        conn_id,
        ControlStream::Awaiting(driver_tx),
        dest,
    );
    // A connected client that never opens its control stream must not
    // hold the connection (and its semaphore permit) forever — the
    // accept-time deadline covers this phase too (one total budget).
    let control_deadline = tokio::time::sleep_until(pre_auth_deadline);
    tokio::pin!(control_deadline);
    let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);
    // Set by the tick arm; the Tick itself is queued at the top of the
    // NEXT iteration, behind reader events drained there (liveness
    // ordering — see below).
    let mut tick_pending = false;

    // Checked ONCE, before the loop — it is loop-invariant. A connection
    // whose arbiter registration did not complete before the pre-auth
    // deadline never enters the drive loop; the reason is the same
    // deadline reason as every other pre-Hello phase.
    if !registered {
        finish_connection(
            driver,
            &mut conn,
            out_rx,
            opener,
            authed,
            ServerTeardown::ControlStreamTimeout,
        )
        .await;
        return;
    }

    let reason: ServerTeardown = 'drive: loop {
        // Liveness ordering: already-read reader events drain BEFORE a
        // pending tick (see drain_reader).
        if let Err(t) = drain_reader(&mut driver, &mut driver_rx, &peer) {
            break 'drive t;
        }
        if tick_pending {
            tick_pending = false;
            let now = Instant::now();
            // Attach the read-time arrivals snapshot: frames the
            // reader already queued drain BEFORE this tick, so the
            // snapshot covers exactly the Pongs that arrived before
            // the tick was created.
            driver.pending.push_back(machine::ServerEvent::Tick {
                now,
                pong_arrivals: driver
                    .shared
                    .arbiter
                    .arrivals()
                    .snapshot_for(driver.conn_id),
            });
        }
        // Process self-targeted feedback first. An ArbitrationResolved::Accept
        // event only enters pending AFTER the winner's purge+claim
        // succeeded (arb_rx arm), so the claim-before-HelloAck invariant
        // holds here.
        if !driver.drain_pending().await {
            // A write interrupted by the purge token surfaces here as a
            // plain drain failure — map it back to the purge reason. An
            // inline expiry teardown stashes its specific reason.
            break 'drive if driver.shutdown.is_cancelled() {
                ServerTeardown::PurgedByArbitration
            } else if let Some(reason) = driver.teardown_reason.take() {
                reason
            } else {
                Teardown::MachineClosed.into()
            };
        }
        tokio::select! {
            biased;
            _ = driver.shutdown.cancelled() => {
                break 'drive ServerTeardown::PurgedByArbitration;
            }
            _ = &mut control_deadline, if matches!(driver.stream, ControlStream::Awaiting(_)) => {
                break 'drive ServerTeardown::ControlStreamTimeout;
            }
            // Channel messages are drained BEFORE the tick fires
            // (biased select) — a Pong that already arrived must be
            // processed before the tick can expire the arbitration it
            // answers. Deadline expiry only matters for dead incumbents,
            // whose drivers are not flooded and keep ticking.
            msg = arb_rx.recv() => {
                // arbitration feedback channel — tiny, rate-limited
                // messages that must not queue behind a reader flood.
                match msg {
                    Some(m) => {
                        // Bound the delivery wait: the remote
                        // ContenderWon path carries no deadline of its
                        // own (a Deferred contender has none). The only
                        // await inside is the claim's registry lock,
                        // taken BEFORE any mutation, so dropping the
                        // wait on timeout is safe; teardown's closed()
                        // then releases the arbitration. One liveness
                        // timeout, analogous to the cleanup round-trips.
                        let round_trip = driver.machine.config().liveness_timeout;
                        match tokio::time::timeout(round_trip, driver.deliver_arb([m])).await {
                            Ok(Some(reason)) => break 'drive reason,
                            Ok(None) => {}
                            Err(_) => {
                                warn!(
                                    "control {peer}: arbitration feedback wait timed out after {round_trip:?} — closing"
                                );
                                break 'drive ServerTeardown::ArbitrationClaimFailed;
                            }
                        }
                    }
                    None => break 'drive ServerTeardown::ArbitrationChannelClosed,
                }
            }
            msg = driver_rx.recv() => {
                match msg {
                    Some(m) => {
                        if let Err(t) = queue_reader_msg(&mut driver, m, &peer) {
                            break 'drive t;
                        }
                    }
                    None => break 'drive ServerTeardown::DriverChannelClosed,
                }
            }
            _ = tick.tick(), if matches!(driver.stream, ControlStream::Open { .. }) => {
                // The machine tick stays per-driver; the arbitration
                // clock lives in the arbiter actor
                // (500 ms interval, MissedTickBehavior::Skip) — drivers
                // never send arbitration ticks. The Tick itself is
                // queued at the top of the next iteration, behind
                // reader events drained there (liveness ordering).
                tick_pending = true;
            }
            // The yamux transport arm sits BEFORE the open-request
            // channel: a continuously-ready out_rx must not starve
            // socket I/O, drop reclamation and the open guard
            // (hardening — the precondition is not attacker-achievable
            // at the current rate limits, since the driver consumes
            // requests far faster than visitors can establish them).
            // Deliberate orderings are preserved: arbitration and
            // reader messages still drain before the tick (a Pong that
            // arrived must be processed before the tick can expire the
            // arbitration it answers).
            item = futures::future::poll_fn(|cx| {
                // Workaround (upstream yamux; see outbound.rs): poll
                // INBOUND first, so drop commands reclaimed during this
                // poll are visible before the opener decides the next
                // outbound open.
                let inbound = conn.poll_next_inbound(cx);
                // The edge maps every open failure to a rejection; log
                // the cause here, where it occurs.
                if let Some(e) = opener.poll_outbound(&mut conn, cx) {
                    warn!("control {peer}: stream open failed: {e}");
                }
                inbound
            }) => {
                match item {
                    Some(Ok(stream)) => {
                        if matches!(driver.stream, ControlStream::Open { .. }) {
                            // v4 invariant: exactly ONE client-opened
                            // stream (the control stream), PROTOCOL.md §3.2.
                            warn!("control {peer}: client opened a second stream — protocol error");
                            break 'drive ServerTeardown::SecondClientStream;
                        }
                        let (rd, wr) = tokio::io::split(stream.compat());
                        // the Hello wait shares the accept-time
                        // deadline — one total pre-auth budget, so a
                        // slow earlier phase cannot restart the clock.
                        driver.machine.arm_hello_deadline(pre_auth_deadline.into_std());
                        let max_frame_payload = driver.machine.config().max_frame_payload;
                        if let Err(t) = driver.stream.open(
                            rd,
                            wr,
                            max_frame_payload,
                            shared.clone(),
                            conn_id,
                        ) {
                            break 'drive t;
                        }
                        info!("control {peer}: control stream open (conn {conn_id})");
                    }
                    Some(Err(e)) => {
                        break 'drive Teardown::connection_error(
                            "yamux connection failed".to_string(),
                            e,
                        )
                        .into()
                    }
                    None => break 'drive Teardown::ConnectionClosedByPeer.into(),
                }
            }
            req = out_rx.recv() => {
                match req {
                    Some(r) => opener.push(r),
                    None => break 'drive ServerTeardown::EdgeChannelClosed,
                }
            }
        }
    };

    finish_connection(driver, &mut conn, out_rx, opener, authed, reason).await;
}

/// The common end-of-connection tail, shared by the drive-loop exit and
/// the never-registered early exit.
///
/// Drop the open-request receiver and the opener BEFORE the first
/// teardown await. The opener is no longer polled, so queued waiters
/// would otherwise park until their own open timeouts, holding visitor
/// and stream permits through the whole close window. Dropping the
/// opener drops the pending oneshot senders (each edge resp_rx
/// resolves as Gone), and dropping out_rx makes new edge sends fail
/// immediately instead of parking in an unpolled channel.
///
/// A connection that never COMPLETED registration (never sent a Hello,
/// or sent one but lost/timed out of registration) holds no registry
/// entry, so its permits are released BEFORE the graceful close and
/// cleanup — such a client must not hold a control permit through the
/// close-drain + close + cleanup round-trips. Registered connections
/// keep the budget through teardown.
async fn finish_connection(
    driver: ControlDriver,
    conn: &mut ServerConn,
    out_rx: mpsc::Receiver<OpenRequest>,
    opener: OutboundOpener,
    authed: crate::admission::AuthedBudget,
    reason: ServerTeardown,
) {
    drop(out_rx);
    drop(opener);
    if driver.registration.registered().is_none() {
        drop(authed);
    }
    driver.teardown(conn, reason).await;
}

/// Drain already-read reader events into the driver's pending queue —
/// the liveness ordering: a timely Pong that arrived in the channel
/// since the last iteration must be processed BEFORE a pending tick
/// can expire the ping it answers. A frame channeled while earlier
/// pending events process still queues behind the tick, but its
/// read-time arrival is already in the shared record, which `process`
/// reconciles before running the tick. Err is the teardown reason (a
/// queue failure or a disconnected channel).
fn drain_reader(
    driver: &mut ControlDriver,
    rx: &mut mpsc::Receiver<ReaderMsg>,
    peer: &str,
) -> Result<(), ServerTeardown> {
    loop {
        match rx.try_recv() {
            Ok(msg) => queue_reader_msg(driver, msg, peer)?,
            Err(mpsc::error::TryRecvError::Empty) => return Ok(()),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                return Err(ServerTeardown::DriverChannelClosed);
            }
        }
    }
}

impl ControlStream {
    /// Transition Awaiting → Open: MOVE the reader sender out of the
    /// Awaiting state into the reader task — no clone remains in the
    /// drive loop, so a reader panic drops the last sender and
    /// `recv()` returns None (reader death becomes visible as
    /// DriverChannelClosed) — and install the write half.
    ///
    /// Err when the stream is not Awaiting: the caller rejects a second
    /// client-opened stream before this, so the Err arm is defensive
    /// only (the Closed placeholder exists solely for this move and is
    /// never observed outside it).
    pub(super) fn open(
        &mut self,
        rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
        wr: tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
        max_frame_payload: u32,
        shared: Arc<Shared>,
        conn_id: ConnId,
    ) -> Result<(), ServerTeardown> {
        let tx = match std::mem::replace(self, ControlStream::Closed) {
            ControlStream::Awaiting(tx) => tx,
            other => {
                *self = other;
                return Err(ServerTeardown::SecondClientStream);
            }
        };
        *self = ControlStream::Open {
            w: wr,
            reader: spawn_control_reader(rd, tx, max_frame_payload, shared, conn_id),
        };
        Ok(())
    }
}

/// The server-side yamux connection type (TLS over TCP, prefixed).
type ServerConn = yamux::Connection<
    tokio_util::compat::Compat<PrefixedStream<tokio_rustls::server::TlsStream<TcpStream>>>,
>;

impl ControlDriver {
    /// Tear the connection down after the drive loop ends: cancel the
    /// visitor pipes, flush + graceful close, then the registry and
    /// arbitration cleanup. `reason` is logged only.
    pub(super) async fn teardown(self, conn: &mut ServerConn, reason: ServerTeardown) {
        let shared = &self.shared;
        let peer = &self.peer;
        let conn_id = self.conn_id;

        // cancel visitor pipes BEFORE the graceful control close. Their
        // accept tasks then return and release stream/data permits even when
        // stream_idle_timeout_secs=0. The watch value remains true for late
        // subscribers holding a cloned destination.
        self.dest.visitor_shutdown.close();

        // Flush + graceful close: frames written just before the close
        // (e.g. a SUPERSEDED Result) must reach the socket before the
        // connection is dropped — otherwise the peer sees only an abrupt
        // TCP/TLS close and never learns why. poll_close then performs the
        // yamux closing handshake and the TLS close_notify.
        // Intentionally duplicated with the client's drain-and-close
        // (client/src/connection/mod.rs, "Flush + graceful close") — a
        // close-handshake fix must land in BOTH copies.
        let flush = async {
            while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await
            {
            }
        };
        let _ = tokio::time::timeout(jumar_common::timing::CLOSE_DRAIN_TIMEOUT, flush).await;
        let _ = tokio::time::timeout(
            jumar_common::timing::CLOSE_TIMEOUT,
            futures::future::poll_fn(|cx| conn.poll_close(cx)),
        )
        .await;

        // ── cleanup ────────────────────────────────────────────────────
        // Every arbiter round-trip gets an absolute bound: a wedged or
        // backlogged actor must not hold the tearing-down connection
        // and its task indefinitely. Cleanup is best-effort at this
        // point — the connection is dying either way.
        let round_trip = self.machine.config().liveness_timeout;
        if tokio::time::timeout(round_trip, shared.arbiter.deregister_conn(conn_id))
            .await
            .is_err()
        {
            warn!("control {peer}: arbiter deregister timed out during cleanup");
        }
        if let ControlStream::Open { reader, .. } = &self.stream {
            reader.abort();
        }
        // Order invariant: unregister BEFORE arbiter.closed() (a third
        // Hello must not register the freed key while the arbitration
        // still references it), and prune AFTER closed() — the
        // in_progress answer is only correct once the dying
        // connection's arbitration has resolved. The two Registry lock
        // takes with the arbiter round-trip between them are therefore
        // load-bearing, not accidental.
        let registered = self.registration.registered().map(|(o, g)| (o.clone(), g));
        if let Some((owner, _generation)) = registered {
            let removed = shared.registry.unregister_if_current(&owner, conn_id).await;
            warn!(
                "control {peer}: principal {} label {:?} disconnected ({}), routes removed: {removed}",
                owner.principal,
                owner.label,
                jumar_common::logging::error_chain(&reason)
            );
        } else {
            warn!(
                "control {peer}: connection ended before registration ({})",
                jumar_common::logging::error_chain(&reason)
            );
        }
        // report the death to the arbitrator whenever this connection
        // ever sent a Hello — a deferred contender's death must ABORT the
        // arbitration (incumbent keeps everything), not leave it running to
        // the deadline, where it would purge a possibly-live incumbent.
        if let Some(owner) = self.registration.hello_owner().cloned() {
            // specialized cleanup notification — the caller is dead and
            // has no reply channel; nothing is routed back into the
            // tearing-down driver (remote Aborted/ContenderWon still route).
            if tokio::time::timeout(round_trip, shared.arbiter.closed(owner.key(), conn_id))
                .await
                .is_err()
            {
                warn!("control {peer}: arbiter closed-notify timed out during cleanup");
            }
        }

        // bound the generations map — prune the entry when no live
        // connection and no arbitration/claim can reference the owner key. Use
        // hello_owner (set on BOTH Hello paths), so a deferred winner that dies
        // before registration also prunes after releasing its claim reservation.
        if let Some(owner) = self.registration.hello_owner().cloned() {
            // Fail closed on timeout: treat the key as still referenced
            // and skip the prune rather than pruning a generation an
            // arbitration might reference.
            let arbitration_in_progress =
                tokio::time::timeout(round_trip, shared.arbiter.in_progress(&owner.key()))
                    .await
                    .unwrap_or(true);
            if shared
                .registry
                .prune_generation_if_idle(&owner, arbitration_in_progress)
                .await
            {
                info!(
                    "control {peer}: pruned idle generation entry for {}/{}",
                    owner.principal, owner.label
                );
            }
        }
    }
}
