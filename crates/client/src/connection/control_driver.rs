//! The client-side control-channel driver: owns the sans-I/O
//! machine, the control-stream writer, the pending queue, the desired
//! routes, the config and the log budgets for one live connection — the
//! client counterpart of the server's ControlDriver. The writer is
//! generic so the driver can be unit-tested against an in-memory duplex.

use jumar_common::logging::{error_chain, info, sanitize_log_field, warn, LogBudget, LogDecision};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::backend::RouteTable;
use crate::config::ClientConfig;
use jumar_common::control::arrivals::{arrival_ttl, PongArrivals};
use jumar_common::control::proto::{msg_type, Liveness};
use jumar_common::control::{channel, machine, Teardown};
use prost::Message as _;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;

use super::connect::EdgeConn;
use super::inbound::InboundGate;

/// Why this client's drive loop ended: the shared reasons ([`Teardown`],
/// wrapped as `Common`) plus the client-only ones. Role-specific reasons
/// live in the role's crate so neither side carries the other's
/// unreachable variants. The Display texts match the historical log lines.
#[derive(Debug)]
pub enum ClientTeardown {
    Common(Teardown),
    CommandChannelClosed,
    ControlChannelClosed,
    /// Client-driven shutdown for an identity change.
    IdentityChange,
}

impl std::error::Error for ClientTeardown {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientTeardown::Common(t) => t.source(),
            _ => None,
        }
    }
}

impl From<Teardown> for ClientTeardown {
    fn from(t: Teardown) -> Self {
        ClientTeardown::Common(t)
    }
}

impl std::fmt::Display for ClientTeardown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientTeardown::Common(t) => t.fmt(f),
            ClientTeardown::CommandChannelClosed => write!(f, "command channel closed"),
            ClientTeardown::ControlChannelClosed => write!(f, "control channel closed"),
            ClientTeardown::IdentityChange => write!(f, "shutdown for identity change"),
        }
    }
}

/// Commands from the main loop to a live connection. Identity changes
/// (token/label/server/CA) do NOT arrive on this channel: they ride the
/// connection's cancellation token so a backpressured control write
/// cannot delay the teardown (the main loop redials once the task
/// ends, PROTOCOL.md §8).
pub enum ConnCommand {
    /// Config reload → apply the new config to the live connection.
    /// One config Arc is the single source of truth; `update_timing` /
    /// `push_routes` say which parts the reload classification says
    /// changed (a timing- or logging-only reload must not push an
    /// identical route snapshot).
    Apply {
        config: Arc<ClientConfig>,
        update_timing: bool,
        push_routes: bool,
    },
}

/// The client's frame→event constructor for the generic sink.
fn client_event(frame: channel::InboundFrame) -> machine::ClientEvent {
    machine::ClientEvent::Frame {
        now: frame.at,
        msg_type: frame.msg_type,
        seq: frame.seq,
        payload: frame.payload,
    }
}

/// Connection key for the arrival record: the map is created per
/// control connection (the client runs one at a time), so a single
/// fixed key is unambiguous within its lifetime.
const ARRIVAL_CONN_KEY: u64 = 0;

/// Client read-time hook: records Pong arrivals in the shared map
/// SYNCHRONOUSLY at read completion, before the frame event queues in
/// the driver channel, so a timely Pong cannot lose to a tick that
/// overtakes its channel delivery. Decode failure → skip the record;
/// the machine still validates the frame and protocol-errors on
/// malformed payloads.
struct PongHook {
    arrivals: PongArrivals,
}

impl channel::ReadHook for PongHook {
    async fn on_read(&mut self, msg_type: u8, payload: &[u8], at: Instant) {
        if msg_type == msg_type::PONG {
            if let Ok(l) = Liveness::decode(payload) {
                self.arrivals.record(ARRIVAL_CONN_KEY, l.nonce, at);
            }
        }
    }
}

pub fn spawn_control_reader<R>(
    rd: R,
    tx: mpsc::Sender<channel::ReaderMsg<machine::ClientEvent>>,
    max_frame_payload: u32,
    arrivals: PongArrivals,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    channel::spawn_reader(
        rd,
        max_frame_payload,
        channel::ChannelSink::new(tx, client_event, PongHook { arrivals }),
    )
}

/// One live connection's control-channel state.
pub struct ClientDriver<W> {
    /// The current config — one Arc, replaced wholesale on Apply; routes
    /// and timing derive from it instead of living in separate copies.
    config: Arc<ClientConfig>,
    host: String,
    port: u16,
    machine: machine::ClientMachine,
    cfg: machine::Config,
    /// Read-time Pong arrival record shared with the reader hook;
    /// reconciled before a tick can expire the ping it answers.
    arrivals: PongArrivals,
    ctrl_w: W,
    pending: VecDeque<machine::ClientEvent>,
    inbound: InboundGate,
    unknown_logs: LogBudget,
    /// per-connection cap on logged server-controlled Result
    /// details, mirroring the server's counter — a malicious server
    /// must not be able to flood the client log with nonterminal Result
    /// frames.
    result_logs: LogBudget,
    /// When the machine reached Established (ReadyForSnapshot). The
    /// supervisor's stability timer starts HERE, not at TCP connect:
    /// a peer that never completes the handshake must not reset the
    /// backoff, however long the attempt lived.
    registered_at: Option<Instant>,
    /// Operator shutdown (identity change): selected against the drive
    /// loop and every control write, so a backpressured write cannot
    /// delay revocation until the stall timeout (the liveness timeout)
    /// expires.
    shutdown: CancellationToken,
}

impl<W: AsyncWrite + Unpin> ClientDriver<W> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<ClientConfig>,
        host: String,
        port: u16,
        edge_ip: Option<IpAddr>,
        machine: machine::ClientMachine,
        cfg: machine::Config,
        ctrl_w: W,
        shutdown: CancellationToken,
    ) -> Self {
        let inbound = InboundGate::new(
            &config,
            Arc::new(RouteTable::new(&config.routes)),
            edge_ip,
            &host,
            port,
        );
        Self {
            config,
            host,
            port,
            machine,
            cfg,
            arrivals: PongArrivals::new(),
            ctrl_w,
            pending: VecDeque::new(),
            inbound,
            unknown_logs: LogBudget::every_k(64),
            result_logs: LogBudget::first_then_suppress(8),
            registered_at: None,
            shutdown,
        }
    }

    pub fn inbound_mut(&mut self) -> &mut InboundGate {
        &mut self.inbound
    }

    /// The read-time Pong arrival record — the reader hook writes into
    /// it (spawn the reader with this clone), the drive loop reconciles
    /// it before deadline enforcement.
    pub fn arrivals(&self) -> PongArrivals {
        self.arrivals.clone()
    }

    /// When this connection registered (ReadyForSnapshot), if it ever
    /// did — the stability timer's start for the supervisor.
    pub fn registered_at(&self) -> Option<Instant> {
        self.registered_at
    }

    /// Queue a snapshot of the current desired routes — constructed in
    /// ONE place so the initial-send and reload-push sites cannot
    /// drift (every snapshot is full state).
    fn queue_current_snapshot(&mut self) {
        self.pending.push_back(machine::ClientEvent::PushSnapshot {
            routes: self
                .config
                .routes
                .iter()
                .map(|r| r.edge.normalized())
                .collect(),
        });
    }

    /// Write one Send action to the control stream. `Err(reason)`
    /// means tear down with that reason. Callers match the action
    /// variant explicitly — a non-Send action is a caller bug, never
    /// a silent no-op.
    pub async fn write_send(
        &mut self,
        seq: u32,
        msg: &jumar_common::control::proto::Message,
    ) -> Result<(), ClientTeardown> {
        let host = self.host.clone();
        let port = self.port;
        let payload = msg.encode();
        let max_frame_payload = self.cfg.max_frame_payload;
        let stall_timeout = self.cfg.liveness_timeout;
        // shared bounded write (cap + stall bound); the Display
        // text is shared, the prefix and consequence are not. The
        // operator shutdown token is selected AGAINST THE WRITE
        // itself: a backpressured control stream (a server that
        // stopped reading) must not delay revocation until the stall
        // timeout — which is the liveness timeout — expires.
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(ClientTeardown::IdentityChange),
            r = channel::write_frame(
                &mut self.ctrl_w,
                msg.type_id(),
                seq,
                &payload,
                max_frame_payload,
                stall_timeout,
            ) => match r {
                Ok(()) => Ok(()),
                Err(e) => {
                    warn!(
                        "control stream to {host}:{port}: {} — reconnecting",
                        error_chain(&e)
                    );
                    Err(Teardown::MachineClosed.into())
                }
            },
        }
    }

    /// Feed one event to the machine and drain the actions.
    /// `Err(reason)` means tear down with that reason. Self-targeted
    /// feedback (ReadyForSnapshot) goes back into `pending`.
    /// Queue one reader message into the pending queue; terminal
    /// messages (EOF, protocol error) return the teardown reason.
    /// Shared by the select arm and the top-of-loop drain so both
    /// queue reader events identically.
    fn queue_reader_msg(
        &mut self,
        msg: channel::ReaderMsg<machine::ClientEvent>,
        host: &str,
        port: u16,
    ) -> Result<(), ClientTeardown> {
        match msg {
            channel::ReaderMsg::Event(ev) => {
                self.pending.push_back(ev);
                Ok(())
            }
            channel::ReaderMsg::Eof(cause) => {
                // The typed io cause travels in the teardown's `source`;
                // the final log line renders the chain via error_chain.
                Err(Teardown::ControlStreamClosed {
                    source: cause.map(|e| Box::new(e) as jumar_common::BoxError),
                }
                .into())
            }
            channel::ReaderMsg::ProtocolError(e) => {
                warn!("control stream to {host}:{port}: frame error: {e}");
                Err(Teardown::FrameError(e).into())
            }
        }
    }

    /// Queue transmission feedback for a successfully written frame:
    /// the machine arms its deadlines (ping liveness, HelloAck wait)
    /// from the write-completion time, not from when the send was
    /// decided. Queued at the back of `pending`: the drive loop
    /// drains the reader channel only at the top of the next
    /// iteration, so any frame read after this write is processed
    /// after this feedback.
    pub(super) fn feed_sent(&mut self, seq: u32) {
        self.pending.push_back(machine::ClientEvent::Sent {
            seq,
            at: Instant::now(),
        });
    }

    pub async fn process(&mut self, event: machine::ClientEvent) -> Result<(), ClientTeardown> {
        let host = self.host.clone();
        let port = self.port;
        // No adapter-side tick reconciliation: the drive loop attaches
        // the read-time Pong arrival snapshot to every tick and the
        // machine reconciles queued-but-timely Pongs itself — no
        // machine tick logic is ever dropped here.
        let actions = self.machine.handle(event);
        for action in actions {
            match action {
                machine::ClientAction::Send { seq, msg } => {
                    self.write_send(seq, &msg).await?;
                    self.feed_sent(seq);
                }
                machine::ClientAction::Close(reason) => {
                    match &reason {
                        machine::CloseReason::ProtocolError(e) => {
                            warn!("connection to {host}:{port}: protocol error: {e}")
                        }
                        machine::CloseReason::SeqExhausted => {
                            warn!("connection to {host}:{port}: seq exhausted — reconnecting")
                        }
                        machine::CloseReason::Rejected { code, detail } => {
                            warn!(
                                "connection to {host}:{port}: rejected ({code:?}): {}",
                                sanitize_log_field(detail, 256)
                            )
                        }
                        machine::CloseReason::PeerDead => {
                            warn!("connection to {host}:{port}: server dead (liveness timeout)")
                        }
                        machine::CloseReason::WaitExpired => {
                            warn!(
                                "connection to {host}:{port}: arbitration wait expired — reconnecting"
                            )
                        }
                        machine::CloseReason::HelloAckTimeout => {
                            warn!(
                                "connection to {host}:{port}: no HelloAck within the liveness timeout — reconnecting"
                            )
                        }
                        machine::CloseReason::Superseded => {
                            warn!(
                                "connection to {host}:{port}: superseded — a live connection holds this owner key"
                            )
                        }
                    }
                    return Err(Teardown::MachineClosed.into());
                }
                machine::ClientAction::ReadyForSnapshot => {
                    self.registered_at = Some(Instant::now());
                    self.queue_current_snapshot();
                }
                machine::ClientAction::SnapshotApplied { accepted, rejected } => {
                    if !accepted.is_empty() {
                        // the ack echoes come from the server — a
                        // malicious server controls these strings, so the
                        // joined line is sanitized before logging.
                        let joined = accepted
                            .iter()
                            .map(jumar_common::format_edge)
                            .collect::<Vec<_>>()
                            .join(", ");
                        info!("registered: {}", sanitize_log_field(&joined, 512));
                    }
                    if !rejected.is_empty() {
                        // Loud and precise: the client keeps its config as the
                        // truth and re-pushes on the next change (PROTOCOL.md
                        // §4.2 — no rollback, KISS). sanitized —
                        // keys and details arrive from the server.
                        let joined = rejected
                            .iter()
                            .map(|r| format!("{}:{}", jumar_common::format_edge(&r.key), r.detail))
                            .collect::<Vec<_>>()
                            .join(", ");
                        warn!("rejected routes: {}", sanitize_log_field(&joined, 512));
                    }
                }
                machine::ClientAction::ResultReceived {
                    code,
                    detail,
                    in_reply_to,
                } => {
                    // server-controlled detail — sanitized and
                    // rate-limited per connection (mirrors the server's),
                    // so a malicious server cannot flood the log with
                    // nonterminal Result frames.
                    match self.result_logs.check() {
                        LogDecision::Log { .. } => {
                            warn!(
                                "connection to {host}:{port}: Result from server (code {code}, in_reply_to {in_reply_to}): {}",
                                sanitize_log_field(&detail, 256)
                            );
                        }
                        LogDecision::Suppress => {
                            warn!(
                                "connection to {host}:{port}: further Result details from this server are not logged"
                            );
                        }
                        LogDecision::Silent => {}
                    }
                }
                machine::ClientAction::PongMatched { .. } => {
                    // Liveness proof — nothing to do client-side.
                }
                machine::ClientAction::UnknownTypeSkipped { msg_type, seq, len } => {
                    if let LogDecision::Log { count } = self.unknown_logs.check() {
                        warn!(
                            "connection to {host}:{port}: skipped unknown message type {msg_type:#04x} (seq {seq}, {len} B){}",
                            if count > 1 {
                                format!(" — {count} total")
                            } else {
                                String::new()
                            }
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Apply one main-loop command; `Err(reason)` means tear down.
    pub(super) fn handle_command(&mut self, cmd: ConnCommand) -> Result<(), ClientTeardown> {
        match cmd {
            ConnCommand::Apply {
                config,
                update_timing,
                push_routes,
            } => {
                // one config Arc replaces the old one wholesale —
                // identity changes never arrive here (they go through
                // Shutdown), so every other field is identical.
                self.config = config;
                if update_timing {
                    // new inbound streams get the new backend connect
                    // timeout and stream idle timeout immediately; the
                    // machine's liveness timeout updates in place
                    // (outstanding pings keep their send timestamps). No
                    // visitor stream is dropped; existing streams keep
                    // their spawn-time idle timeout. the open-frame
                    // deadline is NOT live-mutable — it is the fixed
                    // OPEN_FRAME_TIMEOUT, decoupled from liveness.
                    self.inbound.update_timing(&self.config);
                    self.cfg.liveness_timeout = self.config.liveness_timeout();
                    self.machine
                        .set_liveness_timeout(self.cfg.liveness_timeout, Instant::now());
                    info!(
                        "timing config applied on the live connection: backend_connect_timeout_secs={}, liveness_timeout_secs={}, stream_idle_timeout_secs={}",
                        self.config.backend_connect_timeout_secs,
                        self.config.liveness_timeout_secs,
                        self.config.stream_idle_timeout_secs
                    );
                }
                if push_routes {
                    info!(
                        "config reloaded — pushing route snapshot ({} routes)",
                        self.config.routes.len()
                    );
                    self.inbound
                        .set_routes(Arc::new(RouteTable::new(&self.config.routes)));
                    self.queue_current_snapshot();
                }
            }
        }
        Ok(())
    }

    /// The drive loop: queued events, main-loop commands, control-stream
    /// messages, liveness ticks and inbound visitor streams, until a
    /// teardown reason. `conn` stays with the caller (it also owns the
    /// flush/close teardown).
    pub async fn drive(
        &mut self,
        conn: &mut EdgeConn,
        mut cmd_rx: mpsc::Receiver<ConnCommand>,
        mut ctrl_rx: mpsc::Receiver<channel::ReaderMsg<machine::ClientEvent>>,
    ) -> ClientTeardown {
        let host = self.host.clone();
        let port = self.port;
        let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);
        // Set by the tick arm; the Tick itself is queued at the top of
        // the NEXT iteration, behind reader events drained there
        // (liveness ordering).
        let mut tick_pending = false;
        loop {
            // An operator shutdown is checked before any reader work
            // is drained or processed.
            if self.shutdown.is_cancelled() {
                return ClientTeardown::IdentityChange;
            }
            // Liveness ordering: queue already-read reader events BEFORE
            // a pending tick — a timely Pong that arrived in the channel
            // since the last iteration must be processed before the tick
            // can expire the ping it answers. A frame channeled while
            // earlier pending events process still queues behind the
            // tick, but its read-time arrival is already in the shared
            // record, which `process` reconciles before running the tick.
            loop {
                match ctrl_rx.try_recv() {
                    Ok(msg) => {
                        if let Err(t) = self.queue_reader_msg(msg, &host, port) {
                            return t;
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        return ClientTeardown::ControlChannelClosed;
                    }
                }
            }
            if tick_pending {
                tick_pending = false;
                // Attach the read-time arrivals snapshot: frames the
                // reader already queued drain BEFORE this tick (they
                // were pushed at the top of this iteration), so the
                // snapshot covers exactly the Pongs that arrived
                // before the tick was created.
                self.pending.push_back(machine::ClientEvent::Tick {
                    now: Instant::now(),
                    pong_arrivals: self.arrivals.snapshot_for(ARRIVAL_CONN_KEY),
                });
            }
            while let Some(ev) = self.pending.pop_front() {
                if let Err(t) = self.process(ev).await {
                    return t;
                }
            }
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => {
                    return ClientTeardown::IdentityChange;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(c) => {
                            if let Err(reason) = self.handle_command(c) {
                                return reason;
                            }
                        }
                        None => return ClientTeardown::CommandChannelClosed,
                    }
                }
                msg = ctrl_rx.recv() => {
                    match msg {
                        Some(m) => {
                            if let Err(t) = self.queue_reader_msg(m, &host, port) {
                                return t;
                            }
                        }
                        None => return ClientTeardown::ControlChannelClosed,
                    }
                }
                _ = tick.tick() => {
                    // the Tick itself is queued at the top of the next
                    // iteration, behind reader events drained there
                    // (liveness ordering).
                    tick_pending = true;
                    // bounded growth of the read-time arrival record.
                    self.arrivals.prune(
                        Instant::now(),
                        arrival_ttl(self.cfg.liveness_timeout),
                    );
                    // reap finished request tasks so the set does not
                    // grow for the whole connection lifetime.
                    self.inbound.reap();
                }
                item = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                    match item {
                        // A visitor stream from the server.
                        Some(Ok(stream)) => self.inbound.accept(stream.compat()),
                        Some(Err(e)) => {
                            return Teardown::connection_error(
                                "yamux connection failed".to_string(),
                                e,
                            )
                            .into()
                        }
                        None => return Teardown::ConnectionClosedByPeer.into(),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteConfig;
    use jumar_common::control::{frame, proto};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn client_teardown_display_matches_historical_log_lines() {
        assert_eq!(
            ClientTeardown::CommandChannelClosed.to_string(),
            "command channel closed"
        );
        assert_eq!(
            ClientTeardown::ControlChannelClosed.to_string(),
            "control channel closed"
        );
        assert_eq!(
            ClientTeardown::IdentityChange.to_string(),
            "shutdown for identity change"
        );
        // Shared reasons delegate to the common Display.
        assert_eq!(
            ClientTeardown::from(Teardown::MachineClosed).to_string(),
            "machine closed the connection"
        );
    }

    fn base_config() -> ClientConfig {
        ClientConfig {
            server_addr: "jumar.example.com".to_string(),
            client_id: "test-client".to_string(),
            token: "0123456789abcdef0123456789abcdef".to_string(),
            ca_trust: crate::config::CaTrust::System,
            backend_connect_timeout_secs: 5,
            liveness_timeout_secs: 30,
            stream_idle_timeout_secs: 300,
            expected_visitors_per_client: 64,
            log: Default::default(),
            routes: vec![],
        }
    }

    fn driver() -> (
        ClientDriver<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        Vec<machine::ClientAction>,
        CancellationToken,
    ) {
        let config = base_config();
        let cfg = machine::Config {
            liveness_timeout: config.liveness_timeout(),
            ..machine::Config::default()
        };
        let (machine, initial) = machine::ClientMachine::new(
            cfg.clone(),
            Instant::now(),
            config.client_id.clone(),
            0,
            machine::NO_WAIT_CAP,
        );
        let (w, reader) = tokio::io::duplex(4096);
        let token = CancellationToken::new();
        (
            ClientDriver::new(
                Arc::new(config),
                "edge.example.com".to_string(),
                443,
                None,
                machine,
                cfg,
                w,
                token.clone(),
            ),
            reader,
            initial,
            token,
        )
    }

    #[tokio::test]
    async fn write_send_emits_a_well_formed_hello_frame() {
        // The initial actions of a fresh client machine are the Hello;
        // the shared bounded write must put exactly that frame on the wire.
        let (mut d, mut reader, initial, _token) = driver();
        let machine::ClientAction::Send { seq, msg } = initial.into_iter().next().unwrap() else {
            panic!("expected a Send initial action");
        };
        assert!(d.write_send(seq, &msg).await.is_ok());

        let mut hdr = [0u8; frame::HEADER_LEN];
        reader.read_exact(&mut hdr).await.unwrap();
        let header = frame::decode_header(&hdr, frame::MAX_FRAME_PAYLOAD).unwrap();
        assert_eq!(header.msg_type, proto::msg_type::HELLO);
        assert_eq!(header.seq, 1);
        let mut payload = vec![0u8; header.payload_len as usize];
        reader.read_exact(&mut payload).await.unwrap();
        match proto::decode_message(header.msg_type, &payload).unwrap() {
            Some(proto::Message::Hello(h)) => assert_eq!(h.client_id, "test-client"),
            other => panic!("expected Hello, got {other:?}"),
        }
    }

    #[test]
    fn apply_push_routes_replaces_routes_and_queues_a_snapshot() {
        let (mut d, _reader, _initial, _token) = driver();
        let mut new_config = base_config();
        new_config.routes = vec![RouteConfig {
            edge: jumar_common::parse_edge("new.example.com:443").expect("valid route"),
            backend: "127.0.0.1:8080".to_string(),
            proxy_protocol: Default::default(),
        }];
        assert!(d
            .handle_command(ConnCommand::Apply {
                config: Arc::new(new_config),
                update_timing: false,
                push_routes: true,
            })
            .is_ok());
        assert_eq!(d.config.routes.len(), 1);
        assert_eq!(d.inbound.data_plane_routes().len(), 1);
        assert!(matches!(
            d.pending.pop_front(),
            Some(machine::ClientEvent::PushSnapshot { .. })
        ));
    }

    #[tokio::test]
    async fn cancelled_token_tears_down_with_identity_change() {
        // the operator shutdown rides the cancellation token, not the
        // command channel.
        let (mut d, _reader, initial, token) = driver();
        token.cancel();
        let machine::ClientAction::Send { seq, msg } = initial.into_iter().next().unwrap() else {
            panic!("expected a Send initial action");
        };
        assert!(matches!(
            d.write_send(seq, &msg).await,
            Err(ClientTeardown::IdentityChange)
        ));
    }

    #[tokio::test]
    async fn shutdown_token_interrupts_a_backpressured_write() {
        // regression: a server that stopped reading backpressures the
        // control write; the operator shutdown must interrupt it
        // immediately instead of waiting out the stall timeout (the
        // liveness timeout — 30 s in this fixture).
        let config = base_config();
        let cfg = machine::Config {
            liveness_timeout: config.liveness_timeout(),
            ..machine::Config::default()
        };
        let (machine, initial) = machine::ClientMachine::new(
            cfg.clone(),
            Instant::now(),
            config.client_id.clone(),
            0,
            machine::NO_WAIT_CAP,
        );
        // capacity 1: any frame write blocks until read — and nothing
        // ever reads.
        let (w, _reader) = tokio::io::duplex(1);
        let token = CancellationToken::new();
        let mut d = ClientDriver::new(
            Arc::new(config),
            "edge.example.com".to_string(),
            443,
            None,
            machine,
            cfg,
            w,
            token.clone(),
        );
        let machine::ClientAction::Send { seq, msg } = initial.into_iter().next().unwrap() else {
            panic!("expected a Send initial action");
        };
        let canceller = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            canceller.cancel();
        });
        let r = tokio::time::timeout(Duration::from_secs(5), d.write_send(seq, &msg))
            .await
            .expect(
                "the shutdown must interrupt the stalled write, not wait out the stall timeout",
            );
        assert!(matches!(r, Err(ClientTeardown::IdentityChange)));
    }

    #[test]
    fn apply_update_timing_applies_to_config_machine_and_inbound() {
        let (mut d, _reader, _initial, _token) = driver();
        let mut new_config = base_config();
        new_config.backend_connect_timeout_secs = 7;
        new_config.liveness_timeout_secs = 45;
        new_config.stream_idle_timeout_secs = 42;
        assert!(d
            .handle_command(ConnCommand::Apply {
                config: Arc::new(new_config),
                update_timing: true,
                push_routes: false,
            })
            .is_ok());
        assert_eq!(d.config.backend_connect_timeout_secs, 7);
        assert_eq!(d.cfg.liveness_timeout, Duration::from_secs(45));
        assert_eq!(
            d.inbound.data_plane_timeouts(),
            (Duration::from_secs(7), Duration::from_secs(42))
        );
    }

    // ------------------------------------------------------------------
    // read-time Pong arrival record: the reader hook records
    // synchronously at read time, and the tick reconciliation protects
    // a ping whose Pong event is still queued behind earlier work
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn reader_hook_records_pong_arrivals_at_read_time() {
        let arrivals = PongArrivals::new();
        let (mut w, r) = tokio::io::duplex(1024);
        let (tx, _rx) = mpsc::channel(4);
        let handle = spawn_control_reader(r, tx, frame::MAX_FRAME_PAYLOAD, arrivals.clone());
        let nonce = 0xdead_beef;
        let mut buf = Vec::new();
        frame::encode_frame(
            proto::msg_type::PONG,
            1,
            &proto::Liveness { nonce }.encode_to_vec(),
            &mut buf,
        );
        w.write_all(&buf).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if arrivals.get(ARRIVAL_CONN_KEY, nonce).is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the hook must record the arrival at read time");
        handle.abort();
    }

    /// Read one frame the driver wrote to the duplex and decode it.
    async fn read_wire_message(reader: &mut tokio::io::DuplexStream) -> (u8, u32, proto::Message) {
        let mut hdr = [0u8; frame::HEADER_LEN];
        reader.read_exact(&mut hdr).await.unwrap();
        let h = frame::decode_header(&hdr, frame::MAX_FRAME_PAYLOAD).unwrap();
        let mut payload = vec![0u8; h.payload_len as usize];
        reader.read_exact(&mut payload).await.unwrap();
        let msg = proto::decode_message(h.msg_type, &payload)
            .unwrap()
            .expect("known message type");
        (h.msg_type, h.seq, msg)
    }

    /// Process an event and then drain the feedback it queued (Sent
    /// events), mirroring the drive loop: writes complete inline and
    /// their Sent feedback is processed before any later event.
    async fn process_drained(
        d: &mut ClientDriver<tokio::io::DuplexStream>,
        event: machine::ClientEvent,
    ) -> Result<(), ClientTeardown> {
        d.process(event).await?;
        while let Some(e) = d.pending.pop_front() {
            d.process(e).await?;
        }
        Ok(())
    }

    /// Build a tick event like the drive loop does: with the
    /// read-time Pong arrival snapshot attached.
    fn tick_event(d: &ClientDriver<tokio::io::DuplexStream>, now: Instant) -> machine::ClientEvent {
        machine::ClientEvent::Tick {
            now,
            pong_arrivals: d.arrivals.snapshot_for(ARRIVAL_CONN_KEY),
        }
    }

    #[tokio::test]
    async fn timely_arrival_reconciles_the_ping_on_the_tick() {
        // A Pong read before the liveness deadline but still queued
        // behind earlier pending events must not lose to a tick: the
        // drive loop attaches the read-time arrivals snapshot and the
        // machine reconciles the answered ping itself — the tick is
        // never dropped adapter-side.
        let (mut d, mut reader, _initial, _token) = driver();
        let start = Instant::now();
        // the first ping fires one ping interval (liveness/3 = 10 s)
        // after machine construction
        let tick_at = start + Duration::from_secs(11);
        let ev = tick_event(&d, tick_at);
        assert!(process_drained(&mut d, ev).await.is_ok());
        let (t, _seq, msg) = read_wire_message(&mut reader).await;
        let nonce = match (t, msg) {
            (proto::msg_type::PING, proto::Message::Ping(l)) => l.nonce,
            other => panic!("expected Ping, got {other:?}"),
        };
        // a timely read-time arrival (postdates the ping, within the
        // 30 s liveness timeout), as the reader hook would record it
        d.arrivals
            .record(ARRIVAL_CONN_KEY, nonce, tick_at + Duration::from_secs(5));
        // past the deadline, with the Pong event never processed: the
        // tick carries the snapshot and the machine reconciles.
        let ev = tick_event(&d, tick_at + Duration::from_secs(31));
        let alive = process_drained(&mut d, ev).await.is_ok();
        assert!(alive, "the reconciled ping must not expire");
        assert!(!d.machine.is_closed());
    }

    #[tokio::test]
    async fn expiry_tick_closes_when_no_arrival_is_recorded() {
        // control: without a read-time arrival the same tick closes.
        let (mut d, mut reader, _initial, _token) = driver();
        let start = Instant::now();
        let tick_at = start + Duration::from_secs(11);
        let ev = tick_event(&d, tick_at);
        assert!(process_drained(&mut d, ev).await.is_ok());
        let (_t, _seq, msg) = read_wire_message(&mut reader).await;
        assert!(matches!(msg, proto::Message::Ping(_)));
        let ev = tick_event(&d, tick_at + Duration::from_secs(31));
        let alive = process_drained(&mut d, ev).await.is_ok();
        assert!(!alive, "an unanswered ping past the deadline must close");
        assert!(d.machine.is_closed());
    }

    #[tokio::test]
    async fn timely_arrival_does_not_skip_the_hello_ack_deadline() {
        // Regression: adapter-side tick dropping used to skip ALL
        // tick logic — a recorded timely arrival made every tick
        // return early, so the HelloAck deadline never fired and an
        // unregistered connection stayed open past its bound.
        let (mut d, mut reader, initial, _token) = driver();
        // Write the initial Hello like connection::mod does, so the
        // HelloAck deadline is armed by the Sent feedback.
        for a in &initial {
            if let machine::ClientAction::Send { seq, msg } = a {
                d.write_send(*seq, msg).await.unwrap();
                d.feed_sent(*seq);
            }
        }
        let _hello = read_wire_message(&mut reader).await;
        let start = Instant::now();
        // A ping, confirmed at write time.
        let tick_at = start + Duration::from_secs(11);
        let ev = tick_event(&d, tick_at);
        assert!(process_drained(&mut d, ev).await.is_ok());
        let (t, _seq, msg) = read_wire_message(&mut reader).await;
        let nonce = match (t, msg) {
            (proto::msg_type::PING, proto::Message::Ping(l)) => l.nonce,
            other => panic!("expected Ping, got {other:?}"),
        };
        // a timely read-time arrival for the ping
        d.arrivals
            .record(ARRIVAL_CONN_KEY, nonce, tick_at + Duration::from_secs(5));
        // past the HelloAck deadline (30 s from the confirmed Hello),
        // with the Pong event never processed: the tick is delivered
        // and the deadline still fires.
        let ev = tick_event(&d, tick_at + Duration::from_secs(31));
        let alive = process_drained(&mut d, ev).await.is_ok();
        assert!(
            !alive,
            "the HelloAck deadline must still fire despite the timely arrival"
        );
        assert!(d.machine.is_closed());
    }
}
