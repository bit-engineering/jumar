//! Adapter tests for the v4 control driver. The fixture builds
//! a REAL `ControlDriver` — constructed field-for-field like
//! `drive_control_v4` — whose `ControlStream::Open` write half is one
//! half of a REAL yamux stream over an in-memory `tokio::io::duplex`,
//! backed by a minimal `Shared` (mirroring main.rs construction,
//! including a real `Arbiter::spawn` actor) and the real
//! `spawn_control_reader` task on the read half. The test plays the
//! client: it reads the driver's frames off the wire (decoded with
//! `frame::decode_header` + `proto::decode_message`) and writes client
//! frames into the reader task.
//!
//! What remains e2e-only (docker): the `drive_control_v4` select!
//! loop itself (arb_rx/driver_rx/tick/out_rx/conn-poll wiring, the
//! control-stream deadline, the flush+close handshake and the cleanup
//! path) — these tests drive the driver's methods directly instead —
//! plus the TLS/HTTP-Upgrade handshake and visitor dispatch (edge.rs).
//!
//! Determinism: no real sleeps. All machine times arrive with events;
//! the only timeouts are hang guards on in-memory reads that are
//! expected to complete immediately.

// Import block shared with the tests below (they read it via
// `use super::*`), mirroring the pre-split single-file layout.

use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::arbitration::{AskEvent, TellEvent};
use crate::state::{
    ArbMsg, ClientDest, ConnHandle, OpenRequest, Owner, Principal, ReaderMsg, Shared,
};
use jumar_common::control::proto::{msg_type, ErrorCode, Liveness, Message};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::RouteKey;
use prost::Message as _;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use super::domain::*;
use super::run::*;

use crate::arbitration::OwnerKey;
use crate::config::{LimitsConfig, ListenerMode};

use crate::state::RouteEntry;
use jumar_common::control::channel::FrameSink;
use jumar_common::control::frame;
use jumar_common::control::proto;

#[test]
fn server_teardown_display_matches_historical_log_lines() {
    assert_eq!(
        ServerTeardown::PurgedByArbitration.to_string(),
        "purged by arbitration or liveness"
    );
    assert_eq!(
        ServerTeardown::ControlStreamTimeout.to_string(),
        "client never opened the control stream"
    );
    assert_eq!(
        ServerTeardown::ArbitrationClaimFailed.to_string(),
        "arbitration win: purge+claim failed"
    );
    assert_eq!(
        ServerTeardown::ArbitrationChannelClosed.to_string(),
        "arbitration channel closed"
    );
    assert_eq!(
        ServerTeardown::DriverChannelClosed.to_string(),
        "driver channel closed"
    );
    assert_eq!(
        ServerTeardown::EdgeChannelClosed.to_string(),
        "edge channel closed"
    );
    assert_eq!(
        ServerTeardown::SecondClientStream.to_string(),
        "second client-opened stream"
    );
    // Shared reasons delegate to the common Display.
    assert_eq!(
        ServerTeardown::from(Teardown::ConnectionClosedByPeer).to_string(),
        "connection closed by peer"
    );
}
use std::collections::HashMap;

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::compat::TokioAsyncReadCompatExt;

/// Hang guard for wire/channel reads — not a sleep: every awaited
/// item is expected immediately on the in-memory transport.
const TIMEOUT: Duration = Duration::from_secs(10);

fn principal() -> Principal {
    Principal {
        id: "p1".into(),
        allowed_hostnames: vec!["*.example.com".into()],
        allowed_tcp_ports: vec![25],
    }
}

fn owner(label: &str) -> Arc<Owner> {
    Arc::new(Owner {
        principal: "p1".into(),
        label: label.into(),
    })
}

fn route_key(host: &str, port: u16) -> RouteKey {
    RouteKey {
        port,
        hostname: if host.is_empty() {
            None
        } else {
            Some(host.into())
        },
    }
}

fn hello_payload(label: &str) -> Vec<u8> {
    proto::Hello {
        capabilities: 0,
        client_id: label.into(),
    }
    .encode_to_vec()
}

fn frame_event(msg_type: u8, seq: u32, payload: Vec<u8>) -> machine::ServerEvent {
    machine::ServerEvent::Frame {
        now: Instant::now(),
        msg_type,
        seq,
        payload,
    }
}

/// A minimal Shared mirroring main.rs construction: one
/// principal, the listener table, the preseeded control route and a
/// REAL Arbiter::spawn actor handle (inside Shared::new).
fn test_shared() -> Arc<Shared> {
    let mut principals = HashMap::new();
    principals.insert("test-token-key".to_string(), principal());
    let listener_modes = HashMap::from([(443, ListenerMode::Sni), (25, ListenerMode::Passthrough)]);
    // the control route is preseeded exactly like main.rs.
    let mut routes = HashMap::new();
    routes.insert(route_key("control.example.com", 443), RouteEntry::Control);
    Arc::new(Shared::new(
        LimitsConfig::default(),
        routes,
        principals,
        listener_modes,
        std::collections::HashSet::new(),
    ))
}

/// The adapter fixture: a real ControlDriver over a real yamux
/// control stream, plus the client-side halves the test uses to read
/// the driver's frames and write client frames.
struct Fixture {
    shared: Arc<Shared>,
    driver: ControlDriver,
    /// Client side of the control stream (the test plays the client).
    client_rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    client_wr: tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
    /// Messages from the real spawned control reader task.
    driver_rx: mpsc::Receiver<ReaderMsg>,
    /// This driver's registered arbitration channel — production
    /// registers it at driver start; remote arbitration parts land
    /// here.
    arb_rx: mpsc::UnboundedReceiver<ArbMsg>,
    /// The OpenRequest queue the driver's ClientDest sends into
    /// (held by the drive loop in production).
    out_rx: mpsc::Receiver<OpenRequest>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Fixture {
    /// Build the fixture: Shared + a real yamux client/server pair
    /// over duplex + a ControlDriver constructed exactly like
    /// drive_control_v4 builds it, with ControlStream::Open over the
    /// accepted server-side stream and the real reader task on the
    /// read half.
    async fn new() -> Self {
        let shared = test_shared();
        let conn_id = shared.next_conn_id();
        // Production registers the driver's arbitration channel at
        // start (drive_control_v4); remote parts route here.
        let (arb_tx, arb_rx) = mpsc::unbounded_channel();
        shared.arbiter.register_conn(conn_id, arb_tx).await;

        // Real yamux client+server connection pair over an in-memory
        // duplex (the same compat wrapping connect.rs uses over TLS).
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let mut client_conn = yamux::Connection::new(
            client_io.compat(),
            yamux::Config::default(),
            yamux::Mode::Client,
        );
        let mut server_conn = yamux::Connection::new(
            server_io.compat(),
            yamux::Config::default(),
            yamux::Mode::Server,
        );
        // The client opens the one control stream (PROTOCOL.md §3.2).
        let client_stream = tokio::time::timeout(TIMEOUT, {
            futures::future::poll_fn(|cx| client_conn.poll_new_outbound(cx))
        })
        .await
        .expect("outbound stream open timeout")
        .expect("yamux outbound stream");
        // Both connections must be polled continuously to move frames.
        let client_task = tokio::spawn(async move {
            // No server-opened streams are expected on the client side.
            while let Some(Ok(_)) =
                futures::future::poll_fn(|cx| client_conn.poll_next_inbound(cx)).await
            {}
        });
        let (inbound_tx, mut inbound_rx) = mpsc::channel(4);
        let server_task = tokio::spawn(async move {
            while let Some(Ok(s)) =
                futures::future::poll_fn(|cx| server_conn.poll_next_inbound(cx)).await
            {
                if inbound_tx.send(s).await.is_err() {
                    break;
                }
            }
        });
        // yamux carries the SYN on the stream's first data frame; a
        // zero-length write opens the stream without putting any
        // bytes on the control channel (in production the client's
        // first frame — the Hello — carries the SYN).
        let (client_rd, mut client_wr) = tokio::io::split(client_stream.compat());
        let _ = tokio::time::timeout(TIMEOUT, {
            futures::future::poll_fn(|cx| std::pin::Pin::new(&mut client_wr).poll_write(cx, &[]))
        })
        .await
        .expect("control stream open timeout")
        .expect("control stream open");
        // The server accepts the client-opened control stream.
        let server_stream = tokio::time::timeout(TIMEOUT, inbound_rx.recv())
            .await
            .expect("inbound stream accept timeout")
            .expect("yamux inbound stream");
        let (server_rd, server_wr) = tokio::io::split(server_stream.compat());

        // The real reader task on the server-side read half.
        let (driver_tx, driver_rx) = mpsc::channel(32);
        let reader = spawn_control_reader(
            server_rd,
            driver_tx,
            shared.limits.machine_config().max_frame_payload,
            shared.clone(),
            conn_id,
        );

        let (out_tx, out_rx) = mpsc::channel::<OpenRequest>(64);
        let mut driver = ControlDriver::new(
            shared.clone(),
            principal(),
            "test-peer".into(),
            conn_id,
            ControlStream::Open {
                w: server_wr,
                reader,
            },
            ClientDest::new(&shared, out_tx),
        );
        // production arms the Hello deadline when the control
        // stream opens; the fixture arms a far-future deadline so
        // the arrival check and the registration bound never fire
        // unless a test arms an expired one deliberately.
        driver
            .machine
            .arm_hello_deadline(Instant::now() + Duration::from_secs(3600));

        Self {
            shared,
            driver,
            client_rd,
            client_wr,
            driver_rx,
            arb_rx,
            out_rx,
            tasks: vec![client_task, server_task],
        }
    }

    /// Feed one machine event through the driver (process + drain).
    async fn process(&mut self, ev: machine::ServerEvent) -> bool {
        self.driver.process(ev).await
    }

    /// Process every queued self-targeted feedback event, like the
    /// drive loop's pending drain. Returns false on teardown.
    async fn drain_pending(&mut self) -> bool {
        self.driver.drain_pending().await
    }

    /// Process an event and drain the feedback it queued (Sent
    /// events), mirroring the drive loop: writes complete inline and
    /// their Sent feedback is processed before any later event.
    async fn process_drained(&mut self, ev: machine::ServerEvent) -> bool {
        let alive = self.process(ev).await;
        alive && self.drain_pending().await
    }

    /// Read and decode one frame the driver wrote to the control
    /// stream (header + protobuf message).
    async fn read_message(&mut self) -> (u8, u32, Message) {
        let mut hdr = [0u8; frame::HEADER_LEN];
        let _ = tokio::time::timeout(TIMEOUT, self.client_rd.read_exact(&mut hdr))
            .await
            .expect("frame header timeout")
            .expect("frame header read");
        let h = frame::decode_header(&hdr, frame::MAX_FRAME_PAYLOAD).expect("valid header");
        let mut payload = vec![0u8; h.payload_len as usize];
        let _ = tokio::time::timeout(TIMEOUT, self.client_rd.read_exact(&mut payload))
            .await
            .expect("frame payload timeout")
            .expect("frame payload read");
        let msg = proto::decode_message(h.msg_type, &payload)
            .expect("decodable payload")
            .expect("known message type");
        (h.msg_type, h.seq, msg)
    }

    /// Write one client frame to the control stream.
    async fn send_message(&mut self, msg: &Message, seq: u32) {
        let mut buf = Vec::new();
        frame::encode_frame(msg.type_id(), seq, &msg.encode(), &mut buf);
        self.client_wr.write_all(&buf).await.expect("write frame");
    }

    /// The next message from the real reader task.
    async fn next_reader_msg(&mut self) -> ReaderMsg {
        tokio::time::timeout(TIMEOUT, self.driver_rx.recv())
            .await
            .expect("reader message timeout")
            .expect("reader channel open")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        if let ControlStream::Open { reader, .. } = &self.driver.stream {
            reader.abort();
        }
    }
}

/// Registers `label` through the Hello flow (direct event feed) and
/// consumes the resulting HelloAck frame. Returns the owner key.
async fn register_hello(fx: &mut Fixture, label: &str) -> Arc<Owner> {
    assert!(
        fx.process(frame_event(msg_type::HELLO, 1, hello_payload(label)))
            .await,
        "hello process must not tear down"
    );
    assert!(fx.drain_pending().await, "hello decision must not close");
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
    match msg {
        Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 0),
        _ => panic!("expected HelloAck, got {msg:?}"),
    }
    owner(label)
}

#[test]
fn registration_states_expose_owner_key_consistently() {
    // the owner-key lifecycle encoded in ONE enum — every state
    // that saw a Hello knows its key (cleanup reports the death), and
    // only the claimed state exposes a generation.
    let o = owner("stack-a");
    let none = Registration::None;
    assert!(none.hello_owner().is_none());
    assert!(none.registered().is_none());

    let hello = Registration::HelloReceived { owner: o.clone() };
    assert_eq!(hello.hello_owner().map(|o| o.as_ref()), Some(o.as_ref()));
    assert!(
        hello.registered().is_none(),
        "a deferred contender is not registered"
    );

    let reg = Registration::Registered {
        owner: o.clone(),
        generation: 3,
    };
    assert_eq!(reg.hello_owner().map(|o| o.as_ref()), Some(o.as_ref()));
    let (ro, g) = reg.registered().expect("registered state exposes both");
    assert_eq!(ro.as_ref(), o.as_ref());
    assert_eq!(g, 3);
}

#[tokio::test]
async fn drain_send_writes_a_wellformed_frame() {
    // A Ping (answered in every machine state) makes the machine emit
    // a Send; drain must write a well-formed frame to the real yamux
    // stream: correct type, seq and payload, decodable on the wire.
    let mut fx = Fixture::new().await;
    assert!(
        fx.process(frame_event(
            msg_type::PING,
            1,
            Liveness { nonce: 42 }.encode_to_vec()
        ))
        .await
    );
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::PONG, 1));
    match msg {
        Message::Pong(l) => assert_eq!(l.nonce, 42),
        _ => panic!("expected Pong, got {msg:?}"),
    }
}

#[tokio::test]
async fn drain_close_action_requests_teardown() {
    // A seq gap is a protocol error: the machine emits Close and
    // drain must report teardown (false) with the machine closed.
    let mut fx = Fixture::new().await;
    assert!(
        !fx.process(frame_event(
            msg_type::PING,
            99,
            Liveness { nonce: 1 }.encode_to_vec()
        ))
        .await,
        "seq mismatch must tear the connection down"
    );
}

#[tokio::test]
async fn hello_with_invalid_label_gets_result_frame_then_close() {
    // Label validation is post-upgrade, answered in Hello (PROTOCOL.md §4.1).
    // The machine rejects with Result{LABEL_INVALID} correlated to the
    // Hello seq; drain writes the frame, then the Close action tears
    // down — and the domain path (on_hello) never runs.
    let mut fx = Fixture::new().await;
    assert!(
        !fx.process(frame_event(
            msg_type::HELLO,
            1,
            hello_payload("bad\r\nlabel")
        ))
        .await,
        "invalid label must close the connection"
    );
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::RESULT, 1));
    match msg {
        Message::Result(r) => {
            assert_eq!(r.code, ErrorCode::LabelInvalid as i32);
            assert_eq!(r.in_reply_to, 1);
            assert_eq!(r.detail, "invalid client_id");
        }
        _ => panic!("expected Result, got {msg:?}"),
    }
    // Observable domain state: nothing was registered.
    assert!(fx.shared.registry.with_state(|s| s.conns.is_empty()).await);
}

#[tokio::test]
async fn hello_for_new_owner_registers_and_acks() {
    // The full registration seam: Hello frame → machine HelloReceived
    // → driver on_hello claims the owner key in Shared (real arbiter
    // gate, real register_conn) → HelloDecision::Accept feedback →
    // machine HelloAck written to the wire.
    let mut fx = Fixture::new().await;
    let o = register_hello(&mut fx, "stack-a").await;

    // Domain state: the owner key is claimed by THIS connection.
    {
        let (conn_id, generation) = fx
            .shared
            .registry
            .with_state(|s| {
                let e = s.conns.get(&o).expect("owner registered in conns");
                (e.conn_id, e.generation)
            })
            .await;
        assert_eq!(conn_id, fx.driver.conn_id);
        assert_eq!(generation, 1);
    }
    {
        let g = fx
            .shared
            .registry
            .with_state(|s| s.generations.get(&o).copied())
            .await;
        assert_eq!(g, Some(1));
    }
}

#[tokio::test]
async fn hello_registration_is_bounded_by_the_pre_auth_deadline() {
    // regression: the registry.hello wait was unbounded — an arbiter
    // mailbox backlogged by a Pong flood could hold the registry lock
    // and this connection's permits past the pre-auth budget. The
    // wait is now bounded by the deadline the machine carries; on
    // expiry the driver feeds a Tick and the machine's own
    // enforcement closes the connection. This site keeps
    // machine-authoritative expiry deliberately (see bounded()): a
    // timely decision already queued ahead of the Tick is honored.
    let mut fx = Fixture::new().await;
    // an ALREADY-EXPIRED deadline in real time; the Hello frame
    // carries an earlier machine-now, so the machine accepts it and
    // the carried deadline is what bounds the driver's registry wait.
    fx.driver
        .machine
        .arm_hello_deadline(Instant::now() - Duration::from_secs(10));
    let ev = machine::ServerEvent::Frame {
        now: Instant::now() - Duration::from_secs(20),
        msg_type: msg_type::HELLO,
        seq: 1,
        payload: hello_payload("stack-a"),
    };
    // the timeout path queues the closing Tick; it does not tear
    // down inline
    assert!(fx.process(ev).await);
    // the fed Tick trips the carried-deadline enforcement
    assert!(
        !fx.drain_pending().await,
        "the expired pre-auth deadline must close the connection"
    );
    assert!(fx.driver.machine.is_closed());
}

#[tokio::test]
async fn duplicate_hello_defers_with_wait_hint_and_probes_incumbent() {
    // A Hello for an owner key a live connection holds goes to
    // probe-first arbitration (PROTOCOL.md §4.3): the driver stays unregistered
    // (HelloReceived), the machine gets a Wait decision, the incumbent
    // receives the probe, and the wire HelloAck carries the hint.
    let mut fx = Fixture::new().await;
    let o = owner("stack-a");
    let incumbent_id = 999;
    let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
    fx.shared.arbiter.register_conn(incumbent_id, inc_tx).await;
    fx.shared
        .registry
        .with_state(|s| {
            crate::register::register_conn(
                s,
                &o,
                incumbent_id,
                ConnHandle {
                    shutdown: CancellationToken::new(),
                    visitor_shutdown: crate::state::VisitorShutdown::new(),
                },
            );
        })
        .await;

    assert!(
        fx.process(frame_event(msg_type::HELLO, 1, hello_payload("stack-a")))
            .await
    );

    // Deferred contender: the incumbent keeps the key (the wire
    // HelloAck with the wait hint below proves the deferral).
    assert_eq!(
        fx.shared
            .registry
            .with_state(|s| s
                .conns
                .get(&o)
                .expect("incumbent still holds the key")
                .conn_id)
            .await,
        incumbent_id
    );
    // The probe was routed to the incumbent's arbitration channel,
    // with the top-bit nonce.
    let nonce = match inc_rx.try_recv().expect("probe routed to incumbent") {
        ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
        _ => panic!("expected Probe on the incumbent channel"),
    };
    assert_eq!(nonce >> 63, 1, "arbitration probe nonce has the top bit");

    // The machine answers HelloAck carrying the wait hint.
    assert!(fx.drain_pending().await);
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
    match msg {
        Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 60),
        _ => panic!("expected HelloAck, got {msg:?}"),
    }
}

#[tokio::test]
async fn arbitration_loss_supersedes_deferred_contender() {
    // The deferred flow resolves against the contender: the incumbent
    // proves liveness, the arbitrator routes Superseded into THIS
    // driver's registered arbitration channel, and the driver writes
    // Result{SUPERSEDED} correlated to the Hello seq before teardown.
    let mut fx = Fixture::new().await;
    let o = owner("stack-a");
    let incumbent_id = 999;
    let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
    fx.shared.arbiter.register_conn(incumbent_id, inc_tx).await;
    fx.shared
        .registry
        .with_state(|s| {
            crate::register::register_conn(
                s,
                &o,
                incumbent_id,
                ConnHandle {
                    shutdown: CancellationToken::new(),
                    visitor_shutdown: crate::state::VisitorShutdown::new(),
                },
            );
        })
        .await;
    assert!(
        fx.process(frame_event(msg_type::HELLO, 1, hello_payload("stack-a")))
            .await
    );
    let nonce = match inc_rx.try_recv().expect("probe routed to incumbent") {
        ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
        _ => panic!("expected Probe on the incumbent channel"),
    };
    assert!(fx.drain_pending().await); // HelloAck(wait hint)
    let (t, _, _) = fx.read_message().await;
    assert_eq!(t, msg_type::HELLO_ACK);

    // The incumbent proves liveness (playing its driver's drain):
    // probe write starts, then a timely Pong resolves the arbitration.
    let t0 = Instant::now();
    let key = o.key();
    let _ = fx
        .shared
        .arbiter
        .handle(
            AskEvent::ProbeSending {
                key: key.clone(),
                conn: incumbent_id,
                nonce,
            },
            incumbent_id,
        )
        .await;
    fx.shared
        .arbiter
        .tell(TellEvent::ProbeSent {
            key: key.clone(),
            conn: incumbent_id,
            nonce,
            now: t0,
        })
        .await;
    let reply = fx
        .shared
        .arbiter
        .handle(
            AskEvent::Pong {
                key: key.clone(),
                conn: incumbent_id,
                nonce,
                now: t0,
            },
            incumbent_id,
        )
        .await;
    assert!(reply.is_empty(), "SupersedeContender targets the contender");

    // The resolution arrives on THIS driver's registered channel.
    let msg = tokio::time::timeout(TIMEOUT, fx.arb_rx.recv())
        .await
        .expect("arbitration message timeout")
        .expect("arbitration channel open");
    assert!(
        fx.driver.on_arb_msg(msg).await.is_none(),
        "an Event never requests teardown directly"
    );

    // The machine emits Result{SUPERSEDED} + Close; drain writes the
    // frame, then reports teardown.
    assert!(!fx.drain_pending().await, "superseded must tear down");
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::RESULT, 2));
    match msg {
        Message::Result(r) => {
            assert_eq!(r.code, ErrorCode::Superseded as i32);
            assert_eq!(r.in_reply_to, 1, "correlated to the Hello seq");
        }
        _ => panic!("expected Result, got {msg:?}"),
    }
    // The incumbent keeps the key; the contender never registered.
    assert_eq!(
        fx.shared
            .registry
            .with_state(|s| s.conns.get(&o).expect("incumbent keeps the key").conn_id)
            .await,
        incumbent_id
    );
    assert!(!fx.shared.arbiter.in_progress(&key).await);
}

#[tokio::test]
async fn snapshot_from_registered_owner_applies_routes_and_acks() {
    // The snapshot seam: a RouteSnapshot from the registered owner is
    // validated against the principal's grants + listener table,
    // applied WYSIWYG to Shared.routes, and acked on the wire with
    // the accepted/rejected split.
    let mut fx = Fixture::new().await;
    let o = register_hello(&mut fx, "stack-a").await;

    let good = route_key("a.example.com", 443); // granted host, sni port
    let bad = route_key("evil.other.com", 443); // not in *.example.com
    let snap = proto::RouteSnapshot {
        routes: vec![proto::Route::from_key(&good), proto::Route::from_key(&bad)],
    };
    assert!(
        fx.process(frame_event(
            msg_type::ROUTE_SNAPSHOT,
            2,
            snap.encode_to_vec()
        ))
        .await
    );

    // Applied to the shared routing table under this owner, pointing
    // at this driver's ClientDest; the rejected key is absent and the
    // preseeded control route is untouched.
    let dest_open = fx
        .shared
        .registry
        .with_state(|s| {
            let routes = &s.routes;
            let entry = routes.get(&good).expect("accepted route applied");
            assert_eq!(entry.owned_by().map(|ow| ow.as_ref()), Some(o.as_ref()));
            let RouteEntry::Client { dest: d, .. } = entry else {
                panic!("expected a client destination")
            };
            assert!(!routes.contains_key(&bad), "rejected route not applied");
            let control = routes
                .get(&route_key("control.example.com", 443))
                .expect("control route still preseeded");
            assert!(matches!(control, RouteEntry::Control));
            d.open.clone()
        })
        .await;
    // The applied route's destination is THIS driver's open channel.
    let (req_tx, req_rx) = oneshot::channel();
    dest_open.send(req_tx).await.expect("dest channel live");
    drop(fx.out_rx.recv().await.expect("open request routed"));
    assert!(req_rx.await.is_err(), "dropped unanswered");

    // The machine acks the decision on the wire.
    assert!(fx.drain_pending().await);
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::SNAPSHOT_ACK, 2));
    match msg {
        Message::SnapshotAck(ack) => {
            assert_eq!(ack.accepted.len(), 1);
            let id = ack.accepted[0].identity.as_ref().expect("identity echoed");
            assert_eq!(id.listen_match, "a.example.com");
            assert_eq!(id.listen_port, 443);
            assert_eq!(ack.rejected.len(), 1);
            assert_eq!(ack.rejected[0].code, ErrorCode::GrantMissing as i32);
            assert_eq!(ack.rejected[0].detail, "not_authorized");
        }
        _ => panic!("expected SnapshotAck, got {msg:?}"),
    }
}

#[tokio::test]
async fn arbitration_purge_cancels_token_and_closes_visitor_pipes_synchronously() {
    // Regression: the purge fires the loser's cancellation token and
    // closes its visitor pipes during purge/claim — independent of the
    // loser driver's progress through in-flight writes.
    let mut fx = Fixture::new().await;
    let o = owner("stack-a");
    let incumbent_id = 999;
    let incumbent_token = CancellationToken::new();
    let incumbent_vis = crate::state::VisitorShutdown::new();
    let mut inc_vis_rx = incumbent_vis.subscribe();
    let (inc_tx, _inc_rx) = mpsc::unbounded_channel();
    fx.shared.arbiter.register_conn(incumbent_id, inc_tx).await;
    fx.shared
        .registry
        .with_state(|s| {
            crate::register::register_conn(
                s,
                &o,
                incumbent_id,
                ConnHandle {
                    shutdown: incumbent_token.clone(),
                    visitor_shutdown: incumbent_vis.clone(),
                },
            );
        })
        .await;

    // This driver becomes the deferred contender (the incumbent holds
    // the key), so it has a Hello owner key to claim with.
    assert!(
        fx.process(frame_event(msg_type::HELLO, 1, hello_payload("stack-a")))
            .await
    );
    assert!(fx.drain_pending().await);
    let _hello_ack = fx.read_message().await;

    // The contender wins: the claim purges the incumbent and claims
    // the key atomically.
    assert!(
        fx.driver.claim_after_arbitration_win(incumbent_id).await,
        "the claim succeeds"
    );

    // Regression: the Accept is queued inside the claim, ahead of the
    // fire-and-forget ClaimFinished tell — exactly one, and only on
    // success, so no bounded wait can drop the future between the
    // mutation and the machine event that acts on it.
    let accepts = fx
        .driver
        .pending
        .iter()
        .filter(|e| {
            matches!(
                e,
                machine::ServerEvent::ArbitrationResolved {
                    outcome: machine::ArbitrationOutcome::Accept
                }
            )
        })
        .count();
    assert_eq!(accepts, 1, "the claim queues exactly one Accept");

    // The purge fired the incumbent's token and closed its visitor
    // pipes synchronously — no incumbent driver progress involved.
    assert!(
        incumbent_token.is_cancelled(),
        "the purge cancels the loser's token"
    );
    assert!(
        *inc_vis_rx.borrow_and_update(),
        "the purge closes the loser's visitor pipes synchronously"
    );
    // And the winner now holds the owner key.
    assert_eq!(
        fx.shared
            .registry
            .with_state(|s| s.conns.get(&o).expect("winner holds the key").conn_id)
            .await,
        fx.driver.conn_id
    );
}

#[tokio::test]
async fn purged_token_interrupts_control_writes() {
    // Regression: the purge token is selected against every control
    // write (biased first), so a backpressured write cannot delay purge
    // observation — a pre-fired token fails the write immediately.
    let mut fx = Fixture::new().await;
    register_hello(&mut fx, "stack-a").await;
    fx.driver.shutdown.cancel();
    let actions = vec![machine::ServerAction::Send {
        seq: 99,
        msg: Message::Ping(Liveness { nonce: 7 }),
    }];
    let alive = tokio::time::timeout(TIMEOUT, fx.driver.drain(actions))
        .await
        .expect("a cancelled token must not hang the write");
    assert!(
        !alive,
        "a cancelled purge token fails the control write immediately"
    );
}

#[tokio::test]
async fn snapshot_from_purged_connection_is_inert() {
    // PROTOCOL.md §4.5 stale-update guard through the driver: after the owner
    // key was purged and re-claimed by another connection, this
    // driver's late snapshot is dropped (SnapshotDropped) — no routes
    // applied, no ack written (the next frame on the wire is the Pong
    // answering a fresh Ping, proving nothing was written for the
    // dropped snapshot).
    let mut fx = Fixture::new().await;
    let o = register_hello(&mut fx, "stack-a").await;

    // Simulate the arbitration purge + re-registration by another
    // connection (under the Registry lock).
    let driver_conn_id = fx.driver.conn_id;
    let purged = fx
        .shared
        .registry
        .with_state(|s| {
            let purged = crate::register::purge_conn(s, &o, driver_conn_id);
            crate::register::register_conn(
                s,
                &o,
                4242,
                ConnHandle {
                    shutdown: CancellationToken::new(),
                    visitor_shutdown: crate::state::VisitorShutdown::new(),
                },
            );
            purged
        })
        .await;
    assert!(purged.is_some(), "the incumbent entry was purged");

    let good = route_key("a.example.com", 443);
    let snap = proto::RouteSnapshot {
        routes: vec![proto::Route::from_key(&good)],
    };
    assert!(
        fx.process(frame_event(
            msg_type::ROUTE_SNAPSHOT,
            2,
            snap.encode_to_vec()
        ))
        .await
    );
    assert!(
        !fx.shared
            .registry
            .with_state(|s| s.routes.contains_key(&good))
            .await,
        "stale snapshot applied nothing"
    );
    assert!(fx.drain_pending().await, "SnapshotDropped emits no actions");

    // Nothing was written for the dropped snapshot: the next frame on
    // the wire is the Pong answering this Ping (fed directly, like
    // the snapshot above — a wrongly written SnapshotAck would have
    // been flushed before it).
    assert!(
        fx.process(frame_event(
            msg_type::PING,
            3,
            Liveness { nonce: 7 }.encode_to_vec()
        ))
        .await
    );
    let (t, _, msg) = fx.read_message().await;
    assert_eq!(t, msg_type::PONG);
    match msg {
        Message::Pong(l) => assert_eq!(l.nonce, 7),
        _ => panic!("expected Pong, got {msg:?}"),
    }
}

#[tokio::test]
async fn snapshot_before_registration_is_dropped_defensively() {
    // The machine only emits SnapshotReceived after HelloAccept, but
    // the adapter rejects uniformly anyway: an unregistered
    // driver drops the snapshot and its correlation entry.
    let mut fx = Fixture::new().await;
    let good = route_key("a.example.com", 443);
    fx.driver.on_snapshot(7, vec![good.clone()], vec![]).await;
    assert!(
        !fx.shared
            .registry
            .with_state(|s| s.routes.contains_key(&good))
            .await,
        "unregistered snapshot applied nothing"
    );
    // Nothing was acked either: after the pending queue drains, the
    // next frame on the wire is the Pong answering a fresh Ping (a
    // wrongly written SnapshotAck would have been flushed first).
    assert!(
        fx.drain_pending().await,
        "dropped snapshot emits no actions"
    );
    assert!(
        fx.process(frame_event(
            msg_type::PING,
            1,
            Liveness { nonce: 9 }.encode_to_vec()
        ))
        .await
    );
    let (t, _, msg) = fx.read_message().await;
    assert_eq!(t, msg_type::PONG);
    match msg {
        Message::Pong(l) => assert_eq!(l.nonce, 9),
        _ => panic!("expected Pong, got {msg:?}"),
    }
    assert!(fx.shared.registry.with_state(|s| s.conns.is_empty()).await);
}

#[tokio::test]
async fn reader_task_turns_wire_bytes_into_driver_events() {
    // The full adapter loop over the real transport: client bytes →
    // yamux → the real reader task → ReaderMsg::Event → driver
    // process → domain registration → machine → drain → wire bytes.
    let mut fx = Fixture::new().await;
    fx.send_message(
        &Message::Hello(proto::Hello {
            capabilities: 0,
            client_id: "stack-a".into(),
        }),
        1,
    )
    .await;

    let ev = match fx.next_reader_msg().await {
        ReaderMsg::Event(ev) => ev,
        _ => panic!("expected a frame event from the reader"),
    };
    match &ev {
        machine::ServerEvent::Frame {
            msg_type: t,
            seq,
            payload,
            ..
        } => {
            assert_eq!(*t, msg_type::HELLO);
            assert_eq!(*seq, 1);
            let hello = proto::Hello::decode(&payload[..]).expect("hello payload decodes");
            assert_eq!(hello.client_id, "stack-a");
        }
        _ => panic!("expected a Frame event"),
    }

    assert!(fx.process(ev).await);
    assert!(fx.drain_pending().await);
    let (t, seq, msg) = fx.read_message().await;
    assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
    match msg {
        Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 0),
        _ => panic!("expected HelloAck, got {msg:?}"),
    }
    assert!(
        fx.shared
            .registry
            .with_state(|s| s.conns.contains_key(&owner("stack-a")))
            .await,
        "the wire Hello registered the owner"
    );
}

#[tokio::test]
async fn frame_sink_maps_reader_outcomes_to_driver_messages() {
    // the reader sink maps each outcome to exactly one channel
    // message type — a frame becomes Event(Frame) with the read
    // timestamp, EOF and protocol errors their own variants, and a
    // gone receiver stops the reader (on_frame false).
    let shared = test_shared();
    let (tx, mut rx) = mpsc::channel(8);
    let mut sink = channel::ChannelSink::new(
        tx,
        server_event,
        PongHook {
            shared,
            conn_id: 77,
        },
    );
    let at = Instant::now();
    assert!(
        sink.on_frame(channel::InboundFrame {
            msg_type: msg_type::HELLO,
            seq: 3,
            payload: b"abc".to_vec(),
            at,
        })
        .await
    );
    match rx.recv().await.expect("event delivered") {
        ReaderMsg::Event(machine::ServerEvent::Frame {
            now,
            msg_type: t,
            seq,
            payload,
        }) => {
            assert_eq!(now, at, "the read timestamp is carried through");
            assert_eq!(t, msg_type::HELLO);
            assert_eq!(seq, 3);
            assert_eq!(payload, b"abc");
        }
        _ => panic!("expected a Frame event"),
    }
    sink.on_eof(None).await;
    assert!(matches!(
        rx.recv().await.expect("eof delivered"),
        ReaderMsg::Eof(None)
    ));
    sink.on_protocol_error("bad frame".to_string()).await;
    match rx.recv().await.expect("error delivered") {
        ReaderMsg::ProtocolError(e) => assert_eq!(e, "bad frame"),
        _ => panic!("expected a protocol error message"),
    }
    // A gone receiver stops the reader task (backpressure).
    drop(rx);
    assert!(
        !sink
            .on_frame(channel::InboundFrame {
                msg_type: msg_type::PING,
                seq: 4,
                payload: Vec::new(),
                at,
            })
            .await
    );
}

#[tokio::test]
async fn read_hook_stamps_pong_arrival_at_the_arbiter() {
    // through the real sink: on_read_hook decodes a Pong payload
    // and records its ARRIVAL at the arbiter at read time — so a Pong
    // that arrived before the deadline wins even when the
    // driver-processed Pong event is handled long after it.
    let shared = test_shared();
    let arbiter = shared.arbiter.clone();
    let key = OwnerKey {
        principal: "p1".into(),
        client_id: "stack-a".into(),
    };
    let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
    arbiter.register_conn(1, inc_tx).await;
    let (con_tx, mut con_rx) = mpsc::unbounded_channel();
    arbiter.register_conn(2, con_tx).await;

    let t0 = Instant::now();
    let reply = arbiter
        .handle(
            AskEvent::DuplicateHello {
                key: key.clone(),
                incumbent: 1,
                contender: 2,
                hello_seq: 1,
                now: t0,
            },
            2,
        )
        .await;
    assert_eq!(reply.len(), 1, "WaitHint to the caller");
    let nonce = match inc_rx.try_recv().expect("probe routed") {
        ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
        _ => panic!("expected Probe on the incumbent channel"),
    };
    // Probe transmission starts now (playing the incumbent's drain).
    let _ = arbiter
        .handle(
            AskEvent::ProbeSending {
                key: key.clone(),
                conn: 1,
                nonce,
            },
            1,
        )
        .await;
    arbiter
        .tell(TellEvent::ProbeSent {
            key: key.clone(),
            conn: 1,
            nonce,
            now: t0,
        })
        .await;

    // The reader's read-time hook records the Pong arrival;
    // the timestamp is the reader's read-completion stamp —
    // t0 here, a timely arrival within the probe deadline.
    let (tx, _rx) = mpsc::channel(8);
    let mut sink = channel::ChannelSink::new(tx, server_event, PongHook { shared, conn_id: 1 });
    sink.on_read_hook(msg_type::PONG, &Liveness { nonce }.encode_to_vec(), t0)
        .await;

    // The driver-processed Pong is handled far past the deadline; the
    // arrival record must still win.
    let reply = arbiter
        .handle(
            AskEvent::Pong {
                key: key.clone(),
                conn: 1,
                nonce,
                now: t0 + Duration::from_secs(100),
            },
            1,
        )
        .await;
    assert!(reply.is_empty(), "SupersedeContender targets the contender");
    let msg = con_rx.try_recv().expect("superseded routed to contender");
    assert!(matches!(
        msg,
        ArbMsg::Event(machine::ServerEvent::ArbitrationResolved {
            outcome: machine::ArbitrationOutcome::Superseded
        })
    ));
    assert!(!arbiter.in_progress(&key).await);
}

// ---------------------------------------------------------------------------
// read-time Pong arrival record: the reader records synchronously at read
// time, and the tick reconciliation protects a ping whose Pong event is
// still queued behind earlier pending work
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reader_records_pong_arrivals_in_the_shared_map_at_read_time() {
    // through the REAL reader task: a Pong frame written by the client
    // must appear in the shared arrival map (keyed by this connection)
    // even though its driver event is never processed here.
    let mut fx = Fixture::new().await;
    register_hello(&mut fx, "stack-a").await;
    let nonce = 0xdead_beef;
    fx.send_message(&Message::Pong(Liveness { nonce }), 2).await;
    let arrivals = fx.shared.arbiter.arrivals();
    let conn_id = fx.driver.conn_id;
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if arrivals.get(conn_id, nonce).is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the reader must record the arrival at read time");
}

/// Build a tick event like the drive loop does: with the read-time
/// Pong arrival snapshot attached.
fn tick_event(fx: &Fixture, now: Instant) -> machine::ServerEvent {
    machine::ServerEvent::Tick {
        now,
        pong_arrivals: fx.shared.arbiter.arrivals().snapshot_for(fx.driver.conn_id),
    }
}

#[tokio::test]
async fn timely_arrival_reconciles_the_ping_on_the_tick() {
    // the ping's Pong event is NOT fed to the driver (it waits in the
    // reader channel); the tick carries the read-time arrivals
    // snapshot and the machine reconciles the answered ping itself —
    // the tick is never dropped adapter-side.
    let mut fx = Fixture::new().await;
    register_hello(&mut fx, "stack-a").await;
    let start = Instant::now();
    // the first ping fires one ping interval (liveness/3 = 5 s) after
    // machine construction
    let tick_at = start + Duration::from_secs(6);
    let ev = tick_event(&fx, tick_at);
    assert!(fx.process_drained(ev).await);
    let (t, _seq, msg) = fx.read_message().await;
    let nonce = match (t, msg) {
        (msg_type::PING, Message::Ping(l)) => l.nonce,
        other => panic!("expected Ping, got {other:?}"),
    };
    // a timely read-time arrival (postdates the ping, within the
    // liveness timeout), as the reader would have recorded it
    fx.shared
        .arbiter
        .arrivals()
        .record(fx.driver.conn_id, nonce, tick_at + Duration::from_secs(5));
    // past the deadline, with the Pong event still unprocessed: the
    // tick carries the snapshot and the machine reconciles.
    let ev = tick_event(&fx, tick_at + Duration::from_secs(16));
    let alive = fx.process_drained(ev).await;
    assert!(alive, "the reconciled ping must not expire");
    assert!(!fx.driver.machine.is_closed());
}

#[tokio::test]
async fn expiry_tick_closes_when_no_arrival_is_recorded() {
    // control: without a read-time arrival the same tick closes.
    let mut fx = Fixture::new().await;
    register_hello(&mut fx, "stack-a").await;
    let start = Instant::now();
    let tick_at = start + Duration::from_secs(6);
    let ev = tick_event(&fx, tick_at);
    assert!(fx.process_drained(ev).await);
    let (_t, _seq, msg) = fx.read_message().await;
    assert!(matches!(msg, Message::Ping(_)));
    let ev = tick_event(&fx, tick_at + Duration::from_secs(16));
    let alive = fx.process_drained(ev).await;
    assert!(!alive, "an unanswered ping past the deadline must close");
    assert!(fx.driver.machine.is_closed());
}

#[tokio::test]
async fn timely_arrival_does_not_skip_the_hello_deadline() {
    // Regression: adapter-side tick dropping used to skip ALL tick
    // logic — a recorded timely arrival made every tick return early,
    // so the pre-Hello deadline never fired and a connection that
    // never sent a Hello stayed open past its bound.
    let mut fx = Fixture::new().await;
    let start = Instant::now();
    fx.driver
        .machine
        .arm_hello_deadline(start + Duration::from_secs(10));
    // A ping, confirmed at write time.
    let tick_at = start + Duration::from_secs(6);
    let ev = tick_event(&fx, tick_at);
    assert!(fx.process_drained(ev).await);
    let (t, _seq, msg) = fx.read_message().await;
    let nonce = match (t, msg) {
        (msg_type::PING, Message::Ping(l)) => l.nonce,
        other => panic!("expected Ping, got {other:?}"),
    };
    // a timely read-time arrival for the ping
    fx.shared
        .arbiter
        .arrivals()
        .record(fx.driver.conn_id, nonce, start + Duration::from_secs(8));
    // past the Hello deadline (+10 s), with the Pong event still
    // unprocessed: the tick is delivered and the deadline still fires.
    let ev = tick_event(&fx, start + Duration::from_secs(11));
    let alive = fx.process_drained(ev).await;
    assert!(
        !alive,
        "the Hello deadline must still fire despite the timely arrival"
    );
    assert!(fx.driver.machine.is_closed());
}
