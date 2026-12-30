//! The drive loop: wiring of the reader task, the channels, the
//! arbitration feedback and the yamux connection into one select!, plus
//! the teardown (visitor cancel, flush, graceful close, registry
//! cleanup). Domain state lives in [`super::domain`], the stream-open
//! queue in [`super::outbound`].

use jumar_common::logging::{info, warn, LogBudget};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};

use super::domain::{ControlDriver, ControlStream, Registration, ServerTeardown};
use super::outbound::OutboundOpener;
use crate::arbitration::{ConnId, TellEvent};
use crate::state::{ArbMsg, ClientDest, OpenRequest, Principal, ReaderMsg, Shared};
use jumar_common::control::proto::{msg_type, Liveness};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::prefixed::PrefixedStream;
use prost::Message as _;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Server read-time hook: records Pong arrivals at the arbitrator when
/// the frame is read, before it queues in the driver channel, so a
/// timely Pong cannot lose to a cross-driver tick while still queued
/// in the incumbent's driver channel (#163). Fire-and-forget `tell` —
/// no round-trip await on the read path; mailbox FIFO orders this
/// record before the driver-processed Pong that depends on it
/// (#177 step 2, #163/#180). The timestamp is the reader's
/// read-completion stamp (passed in), not a fresh now() — a post-hook
/// stamp could post-date a probe start and defeat the pre-transmission
/// Pong guard (#256, #181).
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

/// Drive one v4 control connection until it ends, then clean up
/// registration, routes and arbitration state.
pub(crate) async fn drive_control_v4(
    mut conn: ServerConn,
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
) {
    let conn_id = shared.next_conn_id();
    let cfg = machine::Config {
        liveness_timeout: shared.limits.liveness_timeout(),
        max_snapshot_routes: u32::try_from(shared.limits.max_routes_per_snapshot())
            .expect("derived max_routes_per_snapshot is validated to fit u32 (#184)"),
        // #129: a control stream that never receives a Hello is closed
        // after this deadline (pre-Hello connections must not hold their
        // permits indefinitely).
        hello_timeout: shared.limits.handshake_timeout(),
        ..machine::Config::default()
    };
    let (out_tx, mut out_rx) = mpsc::channel::<OpenRequest>(64);
    // #13: bounds concurrent request streams on this connection.
    let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client()));
    // #201: per-source stream budget within this connection — a few
    // addresses holding idle streams cannot starve the client's other
    // routes (round-5 M1).
    let ip_streams = Arc::new(crate::limits::IpStreamBudget::new(
        shared.limits.max_streams_per_ip_per_client(),
    ));
    // #105: reader events (floodable, payload-bearing) go through a BOUNDED
    // channel — a flooding peer backs up against TCP instead of growing
    // memory without bound. Arbitration feedback (tiny, and since #163
    // rate-limited by the arbitrator's per-owner-key probe cooldown:
    // ≤1 probe per owner key per liveness timeout) goes through the
    // unbounded arbitration channel, so it is never dropped or blocked
    // behind a flood — dropping a probe could unfairly purge a live
    // incumbent, and a blocked cross-driver send could deadlock two
    // flooded drivers. (Before #163 the cooldown did not exist and this
    // channel WAS floodable via contender churn — see #163.)
    // #177 step 4 (D5): the channel is registered with the arbiter ACTOR,
    // which owns the routing registry — no drivers map lock. Registration
    // happens before this driver can become an arbitration target
    // (mailbox FIFO orders it before any later event naming conn_id).
    let (driver_tx, mut driver_rx) = mpsc::channel::<ReaderMsg>(32);
    let (arb_tx, mut arb_rx) = mpsc::unbounded_channel::<ArbMsg>();
    shared.arbiter.register_conn(conn_id, arb_tx).await;
    // #187: watch (not Notify) retains the terminal value for visitor tasks
    // that subscribed just before cleanup or inherit a cloned route dest.
    let (visitor_shutdown, _) = watch::channel(false);

    let mut driver = ControlDriver {
        shared: shared.clone(),
        principal,
        peer: peer.clone(),
        conn_id,
        cfg: cfg.clone(),
        machine: machine::ServerMachine::new(cfg.clone(), Instant::now()),
        stream: ControlStream::Awaiting {
            tx: Some(driver_tx),
        },
        pending: VecDeque::new(),
        registration: Registration::None,
        dest: ClientDest {
            open: out_tx,
            streams: streams.clone(),
            ip_streams: ip_streams.clone(),
            visitor_shutdown: visitor_shutdown.clone(),
        },
        shutdown: Arc::new(Notify::new()),
        unknown_logs: LogBudget::every_k(64),
        result_logs: LogBudget::first_then_suppress(8),
    };

    // #150: bounded queue for stream-open requests (see
    // [`OutboundOpener`]). The cap equals the per-client stream limit:
    // every queued request corresponds to a visitor holding a stream
    // permit, so legitimate load never reaches it.
    let mut opener = OutboundOpener::new(shared.limits.max_streams_per_client());
    // A connected client that never opens its control stream must not
    // hold the connection (and its semaphore permit) forever.
    let control_deadline = tokio::time::sleep(shared.limits.handshake_timeout());
    tokio::pin!(control_deadline);
    let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);

    let reason: ServerTeardown = 'drive: loop {
        // Process self-targeted feedback first.
        while let Some(ev) = driver.pending.pop_front() {
            // #110: an ArbitrationResolved::Accept event only enters
            // pending AFTER the winner's purge+claim succeeded (arb_rx
            // arm), so the claim-before-HelloAck invariant holds here.
            if !driver.process(ev).await {
                break 'drive Teardown::MachineClosed.into();
            }
        }
        tokio::select! {
            biased;
            _ = driver.shutdown.notified() => {
                break 'drive ServerTeardown::PurgedByArbitration;
            }
            _ = &mut control_deadline, if matches!(driver.stream, ControlStream::Awaiting { .. }) => {
                break 'drive ServerTeardown::ControlStreamTimeout;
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
                    Some(m) => {
                        if let Some(reason) = driver.on_arb_msg(m).await {
                            break 'drive reason;
                        }
                    }
                    None => break 'drive ServerTeardown::ArbitrationChannelClosed,
                }
            }
            msg = driver_rx.recv() => {
                match msg {
                    Some(ReaderMsg::Event(ev)) => driver.pending.push_back(ev),
                    Some(ReaderMsg::Eof) => {
                        break 'drive Teardown::ControlStreamClosed.into();
                    }
                    Some(ReaderMsg::ProtocolError(e)) => {
                        warn!("control {peer}: frame error: {e}");
                        break 'drive Teardown::FrameError(e.to_string()).into();
                    }
                    None => break 'drive ServerTeardown::DriverChannelClosed,
                }
            }
            _ = tick.tick(), if matches!(driver.stream, ControlStream::Open { .. }) => {
                // #177 step 4 (D3): the machine tick stays per-driver;
                // the ARBITRATION clock moved into the arbiter actor
                // (500 ms interval, MissedTickBehavior::Skip) — drivers
                // no longer send ArbEvent::Tick.
                let now = Instant::now();
                driver.pending.push_back(machine::ServerEvent::Tick { now });
            }
            req = out_rx.recv() => {
                match req {
                    Some(r) => opener.push(r),
                    None => break 'drive ServerTeardown::EdgeChannelClosed,
                }
            }
            item = futures::future::poll_fn(|cx| {
                // The edge maps every open failure to the same
                // rejection; log the cause here, where it occurs.
                if let Some(e) = opener.poll_outbound(&mut conn, cx) {
                    warn!("control {peer}: stream open failed: {e}");
                }
                conn.poll_next_inbound(cx)
            }) => {
                match item {
                    Some(Ok(stream)) => {
                        if matches!(driver.stream, ControlStream::Open { .. }) {
                            // v4 invariant: exactly ONE client-opened
                            // stream (the control stream), #91 amendment §3.
                            warn!("control {peer}: client opened a second stream — protocol error");
                            break 'drive ServerTeardown::SecondClientStream;
                        }
                        let (rd, wr) = tokio::io::split(stream.compat());
                        // #129: the Hello deadline starts when the control
                        // stream opens — until then the client may still
                        // be setting up, and the accept-time deadline
                        // covered that phase.
                        driver.machine.arm_hello_deadline(Instant::now());
                        // #257: MOVE the reader sender out of the Awaiting
                        // state into the reader task — no clone remains in
                        // the drive loop, so a reader panic drops the last
                        // sender and `recv()` returns None (reader death
                        // becomes visible as DriverChannelClosed).
                        let tx = match &mut driver.stream {
                            ControlStream::Awaiting { tx } => tx
                                .take()
                                .expect("awaiting control stream holds the reader sender"),
                            ControlStream::Open { .. } => {
                                unreachable!("second client stream rejected above")
                            }
                        };
                        driver.stream = ControlStream::Open {
                            w: wr,
                            reader: spawn_control_reader(
                                rd,
                                tx,
                                cfg.max_frame_payload,
                                shared.clone(),
                                conn_id,
                            ),
                        };
                        info!("control {peer}: control stream open (conn {conn_id})");
                    }
                    Some(Err(e)) => break 'drive Teardown::ConnectionError(e.to_string()).into(),
                    None => break 'drive Teardown::ConnectionClosedByPeer.into(),
                }
            }
        }
    };

    driver.teardown(&mut conn, reason).await;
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

        // #187: cancel visitor pipes BEFORE the graceful control close. Their
        // accept tasks then return and release stream/data permits even when
        // stream_idle_timeout_secs=0. The watch value remains true for late
        // subscribers holding a cloned destination.
        self.dest.visitor_shutdown.send_replace(true);

        // Flush + graceful close: frames written just before the close
        // (e.g. a SUPERSEDED Result) must reach the socket before the
        // connection is dropped — otherwise the peer sees only an abrupt
        // TCP/TLS close and never learns why. poll_close then performs the
        // yamux closing handshake and the TLS close_notify.
        // Intentionally duplicated with the client's drain-and-close
        // (client/src/connection/mod.rs, "Flush + graceful close"): common
        // stays transport-agnostic (no yamux dependency), so a close-
        // handshake fix must land in BOTH copies (#266).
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
        shared.arbiter.deregister_conn(conn_id).await;
        if let ControlStream::Open { reader, .. } = &self.stream {
            reader.abort();
        }
        let registered = self.registration.registered().map(|(o, g)| (o.clone(), g));
        if let Some((owner, _generation)) = registered {
            // Lock order: conns → routes (register.rs contract).
            let mut conns = shared.conns.lock().await;
            let mut routes_map = shared.routes.lock().await;
            let removed = crate::register::unregister_if_current(
                &mut conns,
                &mut routes_map,
                &owner,
                conn_id,
            );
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
        if let Some(owner) = self.registration.hello_owner().cloned() {
            // #235: specialized cleanup notification — the caller is dead and
            // has no reply channel; nothing is routed back into the
            // tearing-down driver (remote Aborted/ContenderWon still route).
            shared.arbiter.closed(owner.key(), conn_id).await;
        }

        // #109/#186: bound the generations map — prune the entry when no live
        // connection and no arbitration/claim can reference the owner key. Use
        // hello_owner (set on BOTH Hello paths), so a deferred winner that dies
        // before registration also prunes after releasing its claim reservation.
        if let Some(owner) = self.registration.hello_owner().cloned() {
            let arbitration_in_progress = shared.arbiter.in_progress(&owner.key()).await;
            let conns = shared.conns.lock().await;
            let mut generations = shared.generations.lock().await;
            if crate::register::prune_generation_if_idle(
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
}
