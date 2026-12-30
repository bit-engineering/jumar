//! The client-side control-channel driver (#239): owns the sans-I/O
//! machine, the control-stream writer, the pending queue, the desired
//! routes, the config and the log budgets for one live connection — the
//! client counterpart of the server's ControlDriver. The writer is
//! generic so the driver can be unit-tested against an in-memory duplex.

use jumar_common::logging::{info, sanitize_log_field, warn, LogBudget, LogDecision};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::config::{ClientConfig, RouteConfig};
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
    /// Config reload changed only the routes → push a new desired-state
    /// snapshot on the existing control stream (#91).
    PushRoutes(Arc<Vec<RouteConfig>>),
    /// Config reload changed the identity (token/label/server/CA) → tear
    /// down first; the main loop redials (#91 amendment: a live old
    /// connection would win arbitration or leak its routes).
    Shutdown,
    /// #121/#151: non-route timing config changed on reload → apply to the
    /// live task without dropping visitor streams (new streams get the new
    /// backend connect timeout and stream idle timeout immediately; the
    /// machine's liveness timeout updates in place). Existing streams keep
    /// their spawn-time idle timeout.
    UpdateTiming {
        backend_connect_timeout_secs: u64,
        liveness_timeout_secs: u64,
        stream_idle_timeout_secs: u64,
    },
}

/// Messages from the control-stream reader task.
pub enum CtrlMsg {
    Event(machine::ClientEvent),
    Eof,
    ProtocolError(String),
}

/// Client reader sink (#246): maps the shared reader's outcomes to
/// `CtrlMsg`. No read-time hook — the client has no arbitration record.
struct ClientFrameSink {
    tx: mpsc::Sender<CtrlMsg>,
}

impl channel::FrameSink for ClientFrameSink {
    async fn on_frame(&mut self, frame: channel::InboundFrame) -> bool {
        // #105: bounded channel — a flooding server backs up here (TCP
        // backpressure) instead of growing the queue without bound.
        self.tx
            .send(CtrlMsg::Event(machine::ClientEvent::Frame {
                now: frame.at,
                msg_type: frame.msg_type,
                seq: frame.seq,
                payload: frame.payload,
            }))
            .await
            .is_ok()
    }

    async fn on_eof(&mut self) {
        let _ = self.tx.send(CtrlMsg::Eof).await;
    }

    async fn on_protocol_error(&mut self, err: String) {
        let _ = self.tx.send(CtrlMsg::ProtocolError(err)).await;
    }
}

pub fn spawn_control_reader<R>(
    rd: R,
    tx: mpsc::Sender<CtrlMsg>,
    max_frame_payload: u32,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    channel::spawn_reader(rd, max_frame_payload, ClientFrameSink { tx })
}

/// One live connection's control-channel state.
pub struct ClientDriver<W> {
    config: ClientConfig,
    host: String,
    port: u16,
    machine: machine::ClientMachine,
    cfg: machine::Config,
    ctrl_w: W,
    pending: VecDeque<machine::ClientEvent>,
    routes: Arc<Vec<RouteConfig>>,
    inbound: InboundGate,
    unknown_logs: LogBudget,
    /// #134: per-connection cap on logged server-controlled Result
    /// details, mirroring the server's #115 counter — a malicious server
    /// must not be able to flood the client log with nonterminal Result
    /// frames.
    result_logs: LogBudget,
}

impl<W: AsyncWrite + Unpin> ClientDriver<W> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: ClientConfig,
        routes: Arc<Vec<RouteConfig>>,
        host: String,
        port: u16,
        edge_ip: Option<IpAddr>,
        machine: machine::ClientMachine,
        cfg: machine::Config,
        ctrl_w: W,
    ) -> Self {
        let inbound = InboundGate::new(&config, routes.clone(), edge_ip, &host, port);
        Self {
            config,
            host,
            port,
            machine,
            cfg,
            ctrl_w,
            pending: VecDeque::new(),
            routes,
            inbound,
            unknown_logs: LogBudget::every_k(64),
            result_logs: LogBudget::first_then_suppress(8),
        }
    }

    pub fn inbound_mut(&mut self) -> &mut InboundGate {
        &mut self.inbound
    }

    /// Write Send actions to the control stream. Returns false on write
    /// failure.
    pub async fn write_actions(&mut self, actions: Vec<machine::ClientAction>) -> bool {
        let host = self.host.clone();
        let port = self.port;
        for a in actions {
            if let machine::ClientAction::Send { seq, msg } = a {
                let payload = msg.encode();
                // #246: shared bounded write (#104 cap + #106 stall bound);
                // the log text stays role-specific.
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
                    match e {
                        channel::WriteError::CapExceeded(len) => warn!(
                            "control stream to {host}:{port}: outbound {} B frame exceeds the cap — closing (internal error)",
                            len
                        ),
                        channel::WriteError::Io(e) => {
                            warn!("control stream to {host}:{port}: write failed: {e}")
                        }
                        channel::WriteError::Stalled => warn!(
                            "control stream to {host}:{port}: write stalled for {:?} (peer not reading) — reconnecting (#106)",
                            self.cfg.liveness_timeout
                        ),
                    }
                    return false;
                }
            }
        }
        true
    }

    /// Feed one event to the machine and drain the actions. Returns false
    /// when the connection must be torn down. Self-targeted feedback
    /// (ReadyForSnapshot) goes back into `pending`.
    pub async fn process(&mut self, event: machine::ClientEvent) -> bool {
        let host = self.host.clone();
        let port = self.port;
        let actions = self.machine.handle(event);
        for action in actions {
            match action {
                send @ machine::ClientAction::Send { .. } => {
                    if !self.write_actions(vec![send]).await {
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
                        routes: self.routes.iter().map(|r| r.edge.normalized()).collect(),
                    });
                }
                machine::ClientAction::SnapshotApplied { accepted, rejected } => {
                    if !accepted.is_empty() {
                        // #115: the ack echoes come from the server — a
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
                        // truth and re-pushes on the next change (#91
                        // amendment §5 — no rollback, KISS). #115: sanitized —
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
                    // #134: server-controlled detail — sanitized and
                    // rate-limited per connection (mirrors the server's #115),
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
                                "connection to {host}:{port}: further Result details from this server are not logged (#134)"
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
    fn handle_command(&mut self, cmd: ConnCommand) -> Result<(), ClientTeardown> {
        match cmd {
            ConnCommand::PushRoutes(new_routes) => {
                info!(
                    "config reloaded — pushing route snapshot ({} routes)",
                    new_routes.len()
                );
                self.routes = new_routes;
                self.inbound.set_routes(self.routes.clone());
                self.pending.push_back(machine::ClientEvent::PushSnapshot {
                    routes: self.routes.iter().map(|r| r.edge.normalized()).collect(),
                });
            }
            ConnCommand::Shutdown => {
                return Err(ClientTeardown::IdentityChange);
            }
            ConnCommand::UpdateTiming {
                backend_connect_timeout_secs,
                liveness_timeout_secs,
                stream_idle_timeout_secs,
            } => {
                // #121/#151: apply non-route timing changes to the live
                // task — new inbound streams get the new backend
                // connect timeout and stream idle timeout immediately
                // (read per spawn from this config); the machine's
                // liveness timeout updates in place (outstanding
                // pings keep their send timestamps). No visitor
                // stream is dropped; existing streams keep their
                // spawn-time idle timeout. #247: the open-frame
                // deadline is NOT live-mutable — it is the fixed
                // OPEN_FRAME_TIMEOUT, decoupled from liveness.
                self.config.backend_connect_timeout_secs = backend_connect_timeout_secs;
                self.config.liveness_timeout_secs = liveness_timeout_secs;
                self.config.stream_idle_timeout_secs = stream_idle_timeout_secs;
                self.inbound.update_timing(&self.config);
                self.cfg.liveness_timeout = self.config.liveness_timeout();
                self.machine
                    .set_liveness_timeout(self.cfg.liveness_timeout, Instant::now());
                info!(
                    "timing config applied on the live connection (#121/#151): backend_connect_timeout_secs={backend_connect_timeout_secs}, liveness_timeout_secs={liveness_timeout_secs}, stream_idle_timeout_secs={stream_idle_timeout_secs}"
                );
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
        mut ctrl_rx: mpsc::Receiver<CtrlMsg>,
    ) -> ClientTeardown {
        let host = self.host.clone();
        let port = self.port;
        let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);
        loop {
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
                        Some(CtrlMsg::Event(ev)) => self.pending.push_back(ev),
                        Some(CtrlMsg::Eof) => return Teardown::ControlStreamClosed.into(),
                        Some(CtrlMsg::ProtocolError(e)) => {
                            warn!("control stream to {host}:{port}: frame error: {e}");
                            return Teardown::FrameError(e).into();
                        }
                        None => return ClientTeardown::ControlChannelClosed,
                    }
                }
                _ = tick.tick() => {
                    self.pending
                        .push_back(machine::ClientEvent::Tick { now: Instant::now() });
                    // #128: reap finished request tasks so the set does not
                    // grow for the whole connection lifetime.
                    self.inbound.reap();
                }
                item = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                    match item {
                        // A visitor stream from the server (#61/#63).
                        Some(Ok(stream)) => self.inbound.accept(stream.compat()),
                        Some(Err(e)) => return Teardown::ConnectionError(e.to_string()).into(),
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
            ca_cert: None,
            ca_cert_only: false,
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
        let (machine, initial) =
            machine::ClientMachine::new(cfg.clone(), Instant::now(), config.client_id.clone(), 0);
        let (w, reader) = tokio::io::duplex(4096);
        (
            ClientDriver::new(
                config,
                Arc::new(vec![]),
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
    async fn write_actions_emits_a_well_formed_hello_frame() {
        // The initial actions of a fresh client machine are the Hello;
        // the shared bounded write must put exactly that frame on the wire.
        let (mut d, mut reader, initial) = driver();
        assert!(d.write_actions(initial).await);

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
    fn push_routes_replaces_routes_and_queues_a_snapshot() {
        let (mut d, _reader, _initial) = driver();
        let new_routes: Arc<Vec<RouteConfig>> = Arc::new(vec![]);
        assert!(d
            .handle_command(ConnCommand::PushRoutes(new_routes.clone()))
            .is_ok());
        assert!(Arc::ptr_eq(&d.routes, &new_routes));
        assert!(Arc::ptr_eq(d.inbound.data_plane_routes(), &new_routes));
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
    fn update_timing_applies_to_config_machine_and_inbound() {
        let (mut d, _reader, _initial) = driver();
        assert!(d
            .handle_command(ConnCommand::UpdateTiming {
                backend_connect_timeout_secs: 7,
                liveness_timeout_secs: 45,
                stream_idle_timeout_secs: 42,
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
