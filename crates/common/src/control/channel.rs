//! Shared control-channel mechanics: the frame reader task and
//! the bounded frame write, used by both the server and client adapters
//! so protocol changes are made once. Role-specific behavior — event
//! mapping, log text, arbitration hooks — stays in the role loops.

use std::future::Future;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::frame;

/// Messages from the control-stream reader task to its driver. Generic
/// over the role's machine event, so each role's channel carries only
/// its own event type and a lifecycle notice on the wrong channel is
/// unrepresentable instead of a defensive wildcard arm.
pub enum ReaderMsg<E> {
    /// A decoded frame turned into a machine event.
    Event(E),
    /// The control stream reached EOF or a read error. `cause` carries
    /// the typed io error for abnormal ends (reset, truncated frame)
    /// and is None for a clean close between frames; roles carry it
    /// into their teardown's `source` so the operator log line renders
    /// the chain via `logging::error_chain`.
    Eof(Option<std::io::Error>),
    /// A frame-level protocol error detected by the reader (bad version,
    /// oversized frame, truncated header) — protocol-error close.
    ProtocolError(String),
}

/// Read-time hook for [`ChannelSink`]: invoked with the raw frame header
/// type, payload and read-completion timestamp before the frame is
/// delivered. Both roles record Pong arrivals here — synchronously,
/// before any channel send — so a timely Pong cannot lose to a
/// deadline tick that overtakes its channel delivery (see
/// [`super::arrivals`]).
pub trait ReadHook: Send + 'static {
    fn on_read(
        &mut self,
        msg_type: u8,
        payload: &[u8],
        at: Instant,
    ) -> impl Future<Output = ()> + Send;
}

/// The generic reader sink: maps the shared reader's outcomes to
/// [`ReaderMsg<E>`]. Each role supplies its frame→event constructor and
/// a read-time hook, so both adapters share one implementation instead
/// of copying the mapping per crate.
pub struct ChannelSink<E, H: ReadHook> {
    tx: mpsc::Sender<ReaderMsg<E>>,
    to_event: fn(InboundFrame) -> E,
    hook: H,
}

impl<E, H: ReadHook> ChannelSink<E, H> {
    pub fn new(tx: mpsc::Sender<ReaderMsg<E>>, to_event: fn(InboundFrame) -> E, hook: H) -> Self {
        ChannelSink { tx, to_event, hook }
    }
}

impl<E: Send + 'static, H: ReadHook> FrameSink for ChannelSink<E, H> {
    async fn on_frame(&mut self, frame: InboundFrame) -> bool {
        // Bounded channel — a flooding peer backs up here (TCP
        // backpressure) instead of growing the queue without bound.
        self.tx
            .send(ReaderMsg::Event((self.to_event)(frame)))
            .await
            .is_ok()
    }

    async fn on_read_hook(&mut self, msg_type: u8, payload: &[u8], at: Instant) {
        self.hook.on_read(msg_type, payload, at).await;
    }

    async fn on_eof(&mut self, cause: Option<std::io::Error>) {
        let _ = self.tx.send(ReaderMsg::Eof(cause)).await;
    }

    async fn on_protocol_error(&mut self, err: String) {
        let _ = self.tx.send(ReaderMsg::ProtocolError(err)).await;
    }
}

/// One decoded inbound control frame.
pub struct InboundFrame {
    pub msg_type: u8,
    pub seq: u32,
    pub payload: Vec<u8>,
    /// Read timestamp — becomes the machine `Event::Frame` `now`.
    /// stamped at read completion, BEFORE the read hook runs.
    pub at: Instant,
}

/// Sink for the shared reader. Both adapters use the generic
/// [`ChannelSink`]; the trait remains the extension point for tests and
/// special sinks. The server records Pong arrivals at READ time
/// via `on_read_hook`.
pub trait FrameSink: Send + 'static {
    /// One decoded frame, in read order. Returns false when the
    /// receiver is gone — the reader then stops (the role's
    /// channel is bounded, so a flooding peer backs up as TCP
    /// backpressure instead of growing the queue without bound).
    fn on_frame(&mut self, frame: InboundFrame) -> impl Future<Output = bool> + Send;

    /// Hook invoked at READ time with the raw frame header type, payload
    /// and the read-completion timestamp, before the frame is delivered
    /// (the server records Pong arrivals here so a timely Pong cannot
    /// lose to a cross-driver tick while still queued in the incumbent's
    /// driver channel. `at` is the reader's read-completion stamp —
    /// the hook must not substitute a fresh now()).
    fn on_read_hook(
        &mut self,
        _msg_type: u8,
        _payload: &[u8],
        _at: Instant,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    /// EOF or read error on the control stream. `cause` is the typed
    /// io error for abnormal ends (reset, truncated frame) and None
    /// for a clean close between frames.
    fn on_eof(&mut self, cause: Option<std::io::Error>) -> impl Future<Output = ()> + Send;

    /// Frame-level protocol error (bad header, oversized frame, rate
    /// limit exceeded).
    fn on_protocol_error(&mut self, err: String) -> impl Future<Output = ()> + Send;
}

/// Spawn the shared control-frame reader: header decode with the
/// payload cap, the rate bucket over ALL inbound frames, the
/// read-time hook, then delivery to the sink. Terminal outcomes go to
/// the sink exactly once, then the task ends.
pub fn spawn_reader<R, S>(
    mut rd: R,
    max_frame_payload: u32,
    mut sink: S,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    S: FrameSink,
{
    tokio::spawn(async move {
        // one token bucket over ALL incoming control-channel
        // frames (flat cost 1, burst 64, refill 10/s) — a flooding peer
        // is closed as a protocol error instead of starving the driver's
        // tick/out_rx branches or driving unthrottled snapshot work.
        let mut rate = frame::FrameRateLimit::new();
        loop {
            // the header is read with an explicit byte counter:
            // read_exact cannot distinguish a clean close between
            // frames (0 bytes) from a truncated header (1..9 bytes) —
            // both surface as UnexpectedEof. Zero bytes then EOF is
            // the normal teardown path; a PARTIAL header then EOF is
            // a protocol error.
            let mut hdr = [0u8; frame::HEADER_LEN];
            let mut read = 0usize;
            while read < frame::HEADER_LEN {
                match rd.read(&mut hdr[read..]).await {
                    Ok(0) => {
                        if read == 0 {
                            sink.on_eof(None).await;
                        } else {
                            sink.on_protocol_error(format!(
                                "truncated control-frame header ({read} of {} bytes)",
                                frame::HEADER_LEN
                            ))
                            .await;
                        }
                        return;
                    }
                    Ok(n) => read += n,
                    Err(e) => {
                        // a real I/O error (reset, timeout) is
                        // abnormal regardless of how many header
                        // bytes arrived — worth logging. The typed
                        // error travels in `source`, not as text.
                        sink.on_eof(Some(e)).await;
                        return;
                    }
                }
            }
            let h = match frame::decode_header(&hdr, max_frame_payload) {
                Ok(h) => h,
                Err(e) => {
                    sink.on_protocol_error(e.to_string()).await;
                    return;
                }
            };
            if !rate.charge() {
                sink.on_protocol_error("control frame rate limit exceeded".to_string())
                    .await;
                return;
            }
            let mut payload = vec![0u8; h.payload_len as usize];
            if let Err(e) = rd.read_exact(&mut payload).await {
                // A valid header followed by a failed payload read is
                // a truncated frame — abnormal regardless of the kind.
                sink.on_eof(Some(e)).await;
                return;
            }
            // stamp the arrival at READ COMPLETION, before the hook
            // await — a post-hook stamp can post-date a probe start and
            // defeat the pre-transmission Pong guard (arbitration: a
            // Pong that arrived before the probe was written is not
            // liveness proof; the fallback `pong_arrival.unwrap_or(now)`
            // must see the real arrival). The same value goes to the hook
            // and the frame.
            let at = Instant::now();
            sink.on_read_hook(h.msg_type, &payload, at).await;
            let frame = InboundFrame {
                msg_type: h.msg_type,
                seq: h.seq,
                payload,
                at,
            };
            if !sink.on_frame(frame).await {
                return;
            }
        }
    })
}

/// Why a control-frame write failed. The Display text is shared by
/// both roles; each role adds its own prefix and consequence
/// ("— closing" on the server, "— reconnecting" on the client).
/// Display carries context only — the I/O cause travels in `source`
/// and log sites render the chain via `logging::error_chain`, so the
/// operator line is unchanged while the cause stays typed.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// the payload exceeds the protocol cap (internal-bug guard;
    /// acks are bounded by the snapshot hard cap).
    #[error("outbound {0} B frame exceeds the cap (internal error)")]
    CapExceeded(usize),
    /// The write itself failed.
    #[error("control stream write failed")]
    Io(#[source] std::io::Error),
    /// the peer stopped reading; the stall bound fired.
    #[error("control stream write stalled for {0:?} (peer not reading)")]
    Stalled(Duration),
}

/// Encode and write one control frame with the protocol cap and
/// the backpressure-stall bound: a peer that stops reading
/// exhausts the yamux send window and poll_write pends on a waker only
/// the connection poll can fire — a permanent deadlock that would also
/// stop liveness ticks. Bound the stall by a full liveness timeout.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg_type: u8,
    seq: u32,
    payload: &[u8],
    max_frame_payload: u32,
    stall_timeout: Duration,
) -> Result<(), WriteError> {
    if payload.len() > max_frame_payload as usize {
        return Err(WriteError::CapExceeded(payload.len()));
    }
    let mut buf = Vec::with_capacity(frame::HEADER_LEN + payload.len());
    frame::encode_frame(msg_type, seq, payload, &mut buf);
    match tokio::time::timeout(stall_timeout, w.write_all(&buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(WriteError::Io(e)),
        Err(_) => Err(WriteError::Stalled(stall_timeout)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    /// Sink that records when the hook ran, which `at` it received, and
    /// which `at` the delivered frame carried.
    struct RecordingSink {
        hook_started: Arc<Mutex<Option<Instant>>>,
        hook_at: Arc<Mutex<Option<Instant>>>,
        frame_at: Arc<Mutex<Option<Instant>>>,
        hook_delay: Duration,
    }

    impl FrameSink for RecordingSink {
        async fn on_read_hook(&mut self, _msg_type: u8, _payload: &[u8], at: Instant) {
            *self.hook_started.lock().unwrap() = Some(Instant::now());
            *self.hook_at.lock().unwrap() = Some(at);
            tokio::time::sleep(self.hook_delay).await; // hook latency
        }

        async fn on_frame(&mut self, frame: InboundFrame) -> bool {
            *self.frame_at.lock().unwrap() = Some(frame.at);
            false // stop the reader after one frame
        }

        async fn on_eof(&mut self, _cause: Option<std::io::Error>) {}
        async fn on_protocol_error(&mut self, _err: String) {}
    }

    #[tokio::test]
    async fn frame_arrival_is_stamped_before_the_read_hook_runs() {
        // regression: the arrival timestamp must be captured at read
        // completion, BEFORE the hook await. A post-hook stamp can post-date
        // a probe start and let a pre-transmission Pong pass the guard
        // (arbitration fallback `pong_arrival.unwrap_or(now)`). With a
        // sleeping hook, a post-hook stamp would land after hook start;
        // the fixed stamp lands before it and is shared with the hook.
        let hook_started = Arc::new(Mutex::new(None));
        let hook_at = Arc::new(Mutex::new(None));
        let frame_at = Arc::new(Mutex::new(None));
        let sink = RecordingSink {
            hook_started: hook_started.clone(),
            hook_at: hook_at.clone(),
            frame_at: frame_at.clone(),
            hook_delay: Duration::from_millis(50),
        };

        let (mut writer, reader) = tokio::io::duplex(1024);
        let mut buf = Vec::new();
        frame::encode_frame(0x01, 1, b"ping", &mut buf);
        writer.write_all(&buf).await.unwrap();

        let handle = spawn_reader(reader, frame::MAX_FRAME_PAYLOAD, sink);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("reader must finish after the one frame")
            .expect("reader task joined");

        let started = hook_started.lock().unwrap().expect("hook ran");
        let hat = hook_at.lock().unwrap().expect("hook received at");
        let fat = frame_at.lock().unwrap().expect("frame delivered");
        assert_eq!(hat, fat, "hook and frame must share the same stamp");
        assert!(
            fat <= started,
            "frame.at must be stamped before the hook runs (got frame.at={fat:?} hook_start={started:?})"
        );
    }

    /// Sink that records which terminal outcome the reader took.
    struct TerminalSink {
        terminal: Arc<Mutex<Option<String>>>,
    }

    impl FrameSink for TerminalSink {
        async fn on_read_hook(&mut self, _msg_type: u8, _payload: &[u8], _at: Instant) {}
        async fn on_frame(&mut self, _frame: InboundFrame) -> bool {
            true // keep reading until a terminal outcome
        }
        async fn on_eof(&mut self, cause: Option<std::io::Error>) {
            *self.terminal.lock().unwrap() = Some(match cause {
                Some(c) => format!("eof:{c}"),
                None => "eof:clean".to_string(),
            });
        }
        async fn on_protocol_error(&mut self, err: String) {
            *self.terminal.lock().unwrap() = Some(format!("protocol:{err}"));
        }
    }

    async fn run_reader_until_terminal(bytes: &[u8]) -> String {
        let terminal = Arc::new(Mutex::new(None));
        let sink = TerminalSink {
            terminal: terminal.clone(),
        };
        let (mut writer, reader) = tokio::io::duplex(1024);
        writer.write_all(bytes).await.unwrap();
        drop(writer);
        let handle = spawn_reader(reader, frame::MAX_FRAME_PAYLOAD, sink);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("reader must reach a terminal outcome")
            .expect("reader task joined");
        let outcome = terminal.lock().unwrap().clone();
        outcome.expect("terminal outcome recorded")
    }

    #[test]
    fn write_error_display_is_context_only_and_keeps_the_source() {
        // Display texts are pinned — operator log lines must not
        // change accidentally; the cause stays typed in `source` and
        // the chain renders via error_chain (the FsError precedent).
        let e = WriteError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "pipe broken",
        ));
        assert_eq!(e.to_string(), "control stream write failed");
        let src = std::error::Error::source(&e).expect("io source kept");
        assert_eq!(
            src.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(
            crate::logging::error_chain(&e),
            "control stream write failed: pipe broken"
        );
        // source-less variants render as their Display alone.
        assert_eq!(
            crate::logging::error_chain(&WriteError::CapExceeded(70000)),
            "outbound 70000 B frame exceeds the cap (internal error)"
        );
        assert_eq!(
            crate::logging::error_chain(&WriteError::Stalled(Duration::from_secs(15))),
            "control stream write stalled for 15s (peer not reading)"
        );
    }

    #[tokio::test]
    async fn partial_header_then_eof_is_a_protocol_error() {
        // 5 of 10 header bytes, then the peer closes: a truncated
        // frame must NOT be misclassified as a clean teardown.
        let t = run_reader_until_terminal(&[0u8; 5]).await;
        assert!(
            t.starts_with("protocol:truncated control-frame header (5 of 10 bytes)"),
            "got {t}"
        );
    }

    #[tokio::test]
    async fn zero_bytes_then_eof_is_a_clean_close() {
        // the normal teardown path: the peer closes between frames.
        let t = run_reader_until_terminal(&[]).await;
        assert_eq!(t, "eof:clean");
    }
}
