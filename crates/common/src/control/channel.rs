//! Shared control-channel mechanics (#246): the frame reader task and
//! the bounded frame write, used by both the server and client adapters
//! so protocol changes are made once. Role-specific behavior — event
//! mapping, log text, arbitration hooks — stays in the role loops.

use std::future::Future;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::frame;

/// One decoded inbound control frame.
pub struct InboundFrame {
    pub msg_type: u8,
    pub seq: u32,
    pub payload: Vec<u8>,
    /// Read timestamp — becomes the machine `Event::Frame` `now`.
    pub at: Instant,
}

/// Role-supplied sink for the shared reader (#246). Each adapter maps
/// frames and terminal outcomes to its own channel messages; the server
/// additionally records Pong arrivals at READ time (#163) via
/// `on_read_hook`.
pub trait FrameSink: Send + 'static {
    /// One decoded frame, in read order. Returns false when the
    /// receiver is gone — the reader then stops (#105: the role's
    /// channel is bounded, so a flooding peer backs up as TCP
    /// backpressure instead of growing the queue without bound).
    fn on_frame(&mut self, frame: InboundFrame) -> impl Future<Output = bool> + Send;

    /// Hook invoked at READ time with the raw frame header type and
    /// payload, before the frame is delivered (#163: the server records
    /// Pong arrivals here so a timely Pong cannot lose to a cross-driver
    /// tick while still queued in the incumbent's driver channel).
    fn on_read_hook(&mut self, _msg_type: u8, _payload: &[u8]) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    /// EOF or read error on the control stream.
    fn on_eof(&mut self) -> impl Future<Output = ()> + Send;

    /// Frame-level protocol error (bad header, oversized frame, rate
    /// limit exceeded).
    fn on_protocol_error(&mut self, err: String) -> impl Future<Output = ()> + Send;
}

/// Spawn the shared control-frame reader (#246): header decode with the
/// payload cap, the #148/#153 rate bucket over ALL inbound frames, the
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
        // #148/#153: one token bucket over ALL incoming control-channel
        // frames (flat cost 1, burst 64, refill 10/s) — a flooding peer
        // is closed as a protocol error instead of starving the driver's
        // tick/out_rx branches or driving unthrottled snapshot work.
        let mut rate = frame::FrameRateLimit::new();
        loop {
            let mut hdr = [0u8; frame::HEADER_LEN];
            if rd.read_exact(&mut hdr).await.is_err() {
                sink.on_eof().await;
                return;
            }
            let h = match frame::decode_header(&hdr, max_frame_payload) {
                Ok(h) => h,
                Err(e) => {
                    sink.on_protocol_error(e.to_string()).await;
                    return;
                }
            };
            if !rate.charge() {
                sink.on_protocol_error("control frame rate limit exceeded (#148/#153)".to_string())
                    .await;
                return;
            }
            let mut payload = vec![0u8; h.payload_len as usize];
            if rd.read_exact(&mut payload).await.is_err() {
                sink.on_eof().await;
                return;
            }
            // Read-time hook first, then stamp `now` and deliver — the
            // original adapters stamped the event timestamp after the
            // hook's await, and that ordering is preserved here.
            sink.on_read_hook(h.msg_type, &payload).await;
            let frame = InboundFrame {
                msg_type: h.msg_type,
                seq: h.seq,
                payload,
                at: Instant::now(),
            };
            if !sink.on_frame(frame).await {
                return;
            }
        }
    })
}

/// Why a control-frame write failed (#246). Each role maps the variants
/// to its own log text — the wording intentionally differs between
/// server and client.
#[derive(Debug)]
pub enum WriteError {
    /// #104: the payload exceeds the protocol cap (internal-bug guard;
    /// acks are bounded by the snapshot hard cap).
    CapExceeded(usize),
    /// The write itself failed.
    Io(std::io::Error),
    /// #106: the peer stopped reading; the stall bound fired.
    Stalled,
}

/// Encode and write one control frame with the protocol cap (#104) and
/// the backpressure-stall bound (#106): a peer that stops reading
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
        Err(_) => Err(WriteError::Stalled),
    }
}
