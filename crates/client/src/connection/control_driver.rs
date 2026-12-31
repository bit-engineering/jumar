//! The client-side control-channel driver: owns the sans-I/O
//! machine, the control-stream writer, the pending queue, the desired
//! routes, the config and the log budgets for one live connection — the
//! client counterpart of the server's ControlDriver. The writer is
//! generic so the driver can be unit-tested against an in-memory duplex.

use jumar_common::logging::{info, sanitize_log_field, warn, LogBudget, LogDecision};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::backend::RouteTable;
use crate::config::ClientConfig;
use jumar_common::control::{channel, machine, Teardown};
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;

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

/// Commands from the main loop to a live connection.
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
    /// Config reload changed the identity (token/label/server/CA) → tear
    /// down first; the main loop redials (PROTOCOL.md §8: a live old
    /// connection would win arbitration or leak its routes).
    Shutdown,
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

pub fn spawn_control_reader<R>(
    rd: R,
    tx: mpsc::Sender<channel::ReaderMsg<machine::ClientEvent>>,
    max_frame_payload: u32,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    // No read-time hook — the client has no arbitration record.
    channel::spawn_reader(
        rd,
        max_frame_payload,
        channel::ChannelSink::new(tx, client_event, channel::NoHook),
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
    ctrl_w: W,
    pending: VecDeque<machine::ClientEvent>,
    inbound: InboundGate,
    unknown_logs: LogBudget,
    /// per-connection cap on logged server-controlled Result
    /// details, mirroring the server's counter — a malicious server
    /// must not be able to flood the client log with nonterminal Result
    /// frames.
    result_logs: LogBudget,
}

impl<W: AsyncWrite + Unpin> ClientDriver<W> {
    pub fn new(
        config: Arc<ClientConfig>,
        host: String,
        port: u16,
        edge_ip: Option<IpAddr>,
        machine: machine::ClientMachine,
        cfg: machine::Config,
        ctrl_w: W,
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
            ctrl_w,
            pending: VecDeque::new(),
            inbound,
            unknown_logs: LogBudget::every_k(64),
            result_logs: LogBudget::first_then_suppress(8),
        }
    }

    pub fn inbound_mut(&mut self) -> &mut InboundGate {
        &mut self.inbound
    }

    /// Write one Send action to the control stream. Returns false on
    /// write failure. Callers match the action variant explicitly — a
    /// non-Send action is a caller bug, never a silent no-op.
    pub async fn write_send(
        &mut self,
        seq: u32,
        msg: &jumar_common::control::proto::Message,
    ) -> bool {
        let host = self.host.clone();
        let port = self.port;
        let payload = msg.encode();
        // shared bounded write (cap + stall bound); the Display
        // text is shared, the prefix and consequence are not.
        if let Err(e) = channel::write_frame(
            &mut self.ctrl_w,
            msg.type_id(),
            seq,
            &payload,
            self.cfg.max_frame_payload,
            self.cfg.liveness_timeout,
        )
        .await
        {
            warn!("control stream to {host}:{port}: {e} — reconnecting");
            return false;
        }
        true
    }

    /// Feed one event to the machine and drain the actions. Returns false
    /// when the connection must be torn down. Self-targeted feedback
    /// (ReadyForSnapshot) goes back into `pending`.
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
                if let Some(c) = cause {
                    warn!("control stream to {host}:{port}: read failed: {c}");
                }
                Err(Teardown::ControlStreamClosed.into())
            }
            channel::ReaderMsg::ProtocolError(e) => {
                warn!("control stream to {host}:{port}: frame error: {e}");
                Err(Teardown::FrameError(e).into())
            }
        }
    }

    pub async fn process(&mut self, event: machine::ClientEvent) -> bool {
        let host = self.host.clone();
        let port = self.port;
        let actions = self.machine.handle(event);
        for action in actions {
            match action {
                machine::ClientAction::Send { seq, msg } => {
                    if !self.write_send(seq, &msg).await {
                        return false;
                    }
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
                        machine::CloseReason::Superseded => {
                            warn!(
                                "connection to {host}:{port}: superseded — a live connection holds this owner key"
                            )
                        }
                    }
                    return false;
                }
                machine::ClientAction::ReadyForSnapshot => {
                    self.pending.push_back(machine::ClientEvent::PushSnapshot {
                        routes: self
                            .config
                            .routes
                            .iter()
                            .map(|r| r.edge.normalized())
                            .collect(),
                    });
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
        true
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
                    self.pending.push_back(machine::ClientEvent::PushSnapshot {
                        routes: self
                            .config
                            .routes
                            .iter()
                            .map(|r| r.edge.normalized())
                            .collect(),
                    });
                }
            }
            ConnCommand::Shutdown => {
                return Err(ClientTeardown::IdentityChange);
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
            // Liveness ordering: queue already-read reader events BEFORE
            // a pending tick — a timely Pong that arrived in the channel
            // since the last iteration must be processed before the tick
            // can expire the ping it answers. (Residual: a frame
            // channeled while earlier pending events process still
            // queues behind the tick; match_ping_at keeps late Pongs
            // from erasing the deadline.)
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
                self.pending.push_back(machine::ClientEvent::Tick {
                    now: Instant::now(),
                });
            }
            while let Some(ev) = self.pending.pop_front() {
                if !self.process(ev).await {
                    return Teardown::MachineClosed.into();
                }
            }
            tokio::select! {
                biased;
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
    use tokio::io::AsyncReadExt;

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
        (
            ClientDriver::new(
                Arc::new(config),
                "edge.example.com".to_string(),
                443,
                None,
                machine,
                cfg,
                w,
            ),
            reader,
            initial,
        )
    }

    #[tokio::test]
    async fn write_send_emits_a_well_formed_hello_frame() {
        // The initial actions of a fresh client machine are the Hello;
        // the shared bounded write must put exactly that frame on the wire.
        let (mut d, mut reader, initial) = driver();
        let machine::ClientAction::Send { seq, msg } = initial.into_iter().next().unwrap() else {
            panic!("expected a Send initial action");
        };
        assert!(d.write_send(seq, &msg).await);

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
        let (mut d, _reader, _initial) = driver();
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

    #[test]
    fn shutdown_tears_down_with_identity_change() {
        let (mut d, _reader, _initial) = driver();
        match d.handle_command(ConnCommand::Shutdown) {
            Err(ClientTeardown::IdentityChange) => {}
            other => panic!("expected IdentityChange, got {other:?}"),
        }
    }

    #[test]
    fn apply_update_timing_applies_to_config_machine_and_inbound() {
        let (mut d, _reader, _initial) = driver();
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
}
