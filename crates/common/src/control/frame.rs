//! Wire framing for v4 (PROTOCOL.md §3.3; data frames: §6 — minimal data
//! framing). Pure functions — the adapters do the I/O.
//!
//! Control stream frame (10-byte fixed header):
//! ```text
//! +--------------+------+---------+---------+-------------+
//! | wire_version | type |   seq   | length  |   payload   |
//! |    u8 = 4    |  u8  | u32 LE  | u32 LE  | (length B)  |
//! +--------------+------+---------+---------+-------------+
//! ```
//! - `wire_version` is checked before parsing; a mismatch is a
//!   protocol-error close. Framing changes require a version bump.
//! - `type` unknown → skip `length` bytes, continue (counted by the adapter).
//! - `seq` is per-sender, per-connection, monotonic from 1; the machine
//!   enforces strict +1 on receive.
//! - `length` is always present so unknown types can be skipped.
//!
//! Data stream frame (StreamOpenV4): `u32 LE length + payload` — minimal on
//! purpose: one frame per stream, unambiguous by position, version fixed per
//! control connection.

use prost::Message;

pub const WIRE_VERSION: u8 = 4;
pub const HEADER_LEN: usize = 10;
/// Max frame payload (1 MiB) — protocol constant; oversize → protocol-error
/// close + loud log (PROTOCOL.md §3.3).
pub const MAX_FRAME_PAYLOAD: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub msg_type: u8,
    pub seq: u32,
    pub payload_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// wire_version != 4 — checked before parsing (PROTOCOL.md §3.3).
    VersionMismatch(u8),
    /// Payload length beyond the injected cap.
    TooLarge(u32),
    /// Fewer bytes than the header/prefix needs.
    TruncatedHeader,
    /// Header complete but payload bytes missing.
    TruncatedPayload,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::VersionMismatch(v) => write!(f, "wire version {v} != {WIRE_VERSION}"),
            FrameError::TooLarge(n) => write!(f, "frame payload {n} exceeds the cap"),
            FrameError::TruncatedHeader => write!(f, "truncated frame header"),
            FrameError::TruncatedPayload => write!(f, "truncated frame payload"),
        }
    }
}

/// #249: FrameError keeps its manual Display (message texts unchanged)
/// and additionally implements std::error::Error, so it can be used as an
/// error source / boxed error like the other layer enums.
impl std::error::Error for FrameError {}

/// Per-connection inbound control-frame rate limit (#148/#153): ONE token
/// bucket over ALL incoming control-channel frames, flat cost 1 per frame
/// — no per-type weighting (KISS). Burst 64, sustained refill 10 tokens/s;
/// an empty bucket means the peer is flooding and the connection is closed
/// as a protocol error. Both sides enforce it in their control-reader
/// loop, so a frame flood can neither starve the driver's tick/out_rx
/// branches (#148) nor drive unthrottled snapshot work (#153).
///
/// Legitimate traffic stays far below the bucket: one Pong per ping
/// interval, occasional Result frames, and rare RouteSnapshots (initial
/// Hello + config reloads).
#[derive(Debug)]
pub struct FrameRateLimit {
    tokens: f64,
    last: std::time::Instant,
    burst: f64,
    refill_per_sec: f64,
}

impl FrameRateLimit {
    /// Frames that may arrive instantly before the bucket runs dry.
    pub const BURST: u32 = 64;
    /// Sustained refill rate, tokens per second.
    pub const REFILL_PER_SEC: f64 = 10.0;

    pub fn new() -> Self {
        Self::with_limits(Self::BURST, Self::REFILL_PER_SEC)
    }

    /// #167: configurable bucket — used for the client data-plane
    /// stream-open rate limit (knob-driven burst/refill) in addition to
    /// the fixed control-channel defaults above.
    pub fn with_limits(burst: u32, refill_per_sec: f64) -> Self {
        Self {
            tokens: burst as f64,
            last: std::time::Instant::now(),
            burst: burst as f64,
            refill_per_sec,
        }
    }

    /// Charge one incoming control frame. Returns false when the bucket
    /// is empty — the caller must close the connection as a protocol
    /// error (#148/#153).
    pub fn charge(&mut self) -> bool {
        self.charge_at(std::time::Instant::now())
    }

    /// Charge one frame at an injected time (#248: injected-time API
    /// matching the machine paradigm — tests drive the clock instead of
    /// sleeping or mutating private fields).
    pub fn charge_at(&mut self, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Default for FrameRateLimit {
    fn default() -> Self {
        Self::new()
    }
}

pub fn encode_header(msg_type: u8, seq: u32, payload_len: u32, out: &mut Vec<u8>) {
    out.push(WIRE_VERSION);
    out.push(msg_type);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
}

/// Decode a control-frame header from the front of `buf`. `max_payload` is
/// the injected cap (#100: tests shrink it).
pub fn decode_header(buf: &[u8], max_payload: u32) -> Result<FrameHeader, FrameError> {
    if buf.len() < HEADER_LEN {
        return Err(FrameError::TruncatedHeader);
    }
    if buf[0] != WIRE_VERSION {
        return Err(FrameError::VersionMismatch(buf[0]));
    }
    let msg_type = buf[1];
    let seq = u32::from_le_bytes(buf[2..6].try_into().expect("slice len checked"));
    let payload_len = u32::from_le_bytes(buf[6..10].try_into().expect("slice len checked"));
    if payload_len > max_payload {
        return Err(FrameError::TooLarge(payload_len));
    }
    Ok(FrameHeader {
        msg_type,
        seq,
        payload_len,
    })
}

/// Total bytes of one control frame once its header is known.
pub fn frame_len(h: &FrameHeader) -> usize {
    HEADER_LEN + h.payload_len as usize
}

/// Encode one complete control frame (header + payload).
pub fn encode_frame(msg_type: u8, seq: u32, payload: &[u8], out: &mut Vec<u8>) {
    encode_header(msg_type, seq, payload.len() as u32, out);
    out.extend_from_slice(payload);
}

/// Data-plane framing: u32 LE length + payload.
pub fn encode_data_frame(payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

/// Decode a data frame from the front of `buf`; returns (consumed, payload).
pub fn decode_data_frame(buf: &[u8], max_payload: u32) -> Result<(usize, &[u8]), FrameError> {
    if buf.len() < 4 {
        return Err(FrameError::TruncatedHeader);
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().expect("slice len checked"));
    if len > max_payload {
        return Err(FrameError::TooLarge(len));
    }
    if buf.len() < 4 + len as usize {
        return Err(FrameError::TruncatedPayload);
    }
    Ok((4 + len as usize, &buf[4..4 + len as usize]))
}

// ---------------------------------------------------------------------------
// Raw protobuf wire walker
// ---------------------------------------------------------------------------
//
// prost discards unknown fields on decode, so unknown-content detection must
// happen on the RAW bytes before decoding (PROTOCOL.md §4.6: decode → re-encode →
// length-compare). These helpers walk the wire format directly.

/// Read a varint at `pos`; returns (value, new_pos). None on truncation
/// or u64 overflow (#122: the 10th byte may carry only the low bit —
/// prost rejects larger payloads; we must too, rather than silently
/// wrapping). NOTE: overlong (non-minimal) encodings are NOT rejected
/// here — non-canonical Identity encodings are caught separately by
/// `reencode_len_differs` via the re-encode length compare (PROTOCOL.md §4.6).
fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *buf.get(pos)?;
        pos += 1;
        if shift == 63 && (b & 0x7f) > 1 {
            return None;
        }
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((value, pos));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// One field encountered during a raw walk (#241).
struct Field<'a> {
    /// Field number (key >> 3).
    number: u32,
    /// Raw value bytes for length-delimited fields (wire type 2); None for
    /// varint / fixed32 / fixed64 fields.
    value: Option<&'a [u8]>,
}

/// Walk every field of `buf`, invoking `on_field` for each (#241: ONE
/// walker behind `wire_clean` / `length_delimited_fields` /
/// `count_fields_capped` — the three copies had drifted: `wire_clean`
/// missed the oversized-key check the other two had).
///
/// Returns None — FAIL-CLOSED (#179/#204) — on malformed input, field
/// zero, oversized keys (prost rejects them), groups and invalid wire
/// types; `Some` means the WHOLE buffer walked cleanly, so every field was
/// seen. The callback returns None to bail early (the count cap). All
/// arithmetic is checked: safe on arbitrary input by construction.
fn walk_fields<'a>(buf: &'a [u8], mut on_field: impl FnMut(Field<'a>) -> Option<()>) -> Option<()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let (key, p) = read_varint(buf, pos)?;
        pos = p;
        if key > u64::from(u32::MAX) || key >> 3 == 0 {
            return None;
        }
        let number = (key >> 3) as u32;
        match key & 7 {
            0 => {
                let (_, p) = read_varint(buf, pos)?;
                pos = p;
                on_field(Field {
                    number,
                    value: None,
                })?;
            }
            1 => {
                let end = pos.checked_add(8)?;
                if end > buf.len() {
                    return None;
                }
                on_field(Field {
                    number,
                    value: None,
                })?;
                pos = end;
            }
            2 => {
                let (len, p) = read_varint(buf, pos)?;
                pos = p;
                let len = usize::try_from(len).ok()?;
                let end = pos.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                on_field(Field {
                    number,
                    value: Some(&buf[pos..end]),
                })?;
                pos = end;
            }
            5 => {
                let end = pos.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                on_field(Field {
                    number,
                    value: None,
                })?;
                pos = end;
            }
            _ => return None,
        }
    }
    Some(())
}

/// Walk all fields of a protobuf message; true when the entire buffer is
/// consumed by well-formed fields (varint / fixed64 / length-delimited /
/// fixed32). Groups, invalid wire types, field zero and oversized keys
/// → false. All arithmetic is checked (#122): safe on arbitrary input by
/// construction.
pub fn wire_clean(buf: &[u8]) -> bool {
    walk_fields(buf, |_| Some(())).is_some()
}

/// Raw bytes of every occurrence of a length-delimited field in `buf`.
///
/// #179/#204: FAIL-CLOSED like `count_fields_capped` — malformed input,
/// field zero, oversized keys, groups and invalid wire types all return
/// `None`. Returning partial results let a group inside a Route hide
/// Identity occurrences from the duplicate/unknown-content checks while
/// prost skipped the group and decoded them (#204). `Some` means the
/// WHOLE buffer walked cleanly, so every occurrence was collected.
pub fn length_delimited_fields(buf: &[u8], field_number: u32) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    walk_fields(buf, |f| {
        if f.number == field_number {
            if let Some(v) = f.value {
                out.push(v);
            }
        }
        Some(())
    })?;
    Some(out)
}

/// Count length-delimited occurrences of `field_number` in `buf`, bailing
/// early with `None` once the count exceeds `cap` (#104: bounds the work an
/// adversarial snapshot can force *before* decoding — this runs on raw,
/// not yet prost-validated bytes, so all arithmetic is checked).
///
/// #179: the walk is FAIL-CLOSED. Malformed input, field zero, keys prost
/// would reject, groups, and invalid wire types all return `None`. Stopping
/// at a group and returning the count so far let prost skip the group and
/// decode an unbounded number of routes following it.
pub fn count_fields_capped(buf: &[u8], field_number: u32, cap: usize) -> Option<usize> {
    let mut count = 0usize;
    walk_fields(buf, |f| {
        if f.number == field_number && f.value.is_some() {
            count = count.checked_add(1)?;
            if count > cap {
                return None;
            }
        }
        Some(())
    })?;
    Some(count)
}

/// True when `decoded` re-encodes to a different LENGTH than the `raw`
/// bytes it was decoded from — i.e. the peer sent content this binary does
/// not know (prost discards unknown fields on decode) or used a
/// non-canonical encoding. This is the identity-rule check (PROTOCOL.md §4.6):
/// unknown content inside `Identity` → reject that route with
/// IDENTITY_UNSUPPORTED. Spec-literal length-compare.
///
/// #241: takes the ALREADY-DECODED message, so a caller that decoded the
/// enclosing message once (RouteSnapshot → Route → Identity) does not
/// decode the raw bytes a second time.
pub fn reencode_len_differs<M: Message>(decoded: &M, raw: &[u8]) -> bool {
    decoded.encode_to_vec().len() != raw.len()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::proto::{Hello, Identity};

    #[test]
    fn rate_limit_allows_burst_then_blocks() {
        // #148/#153: burst 64 frames instantly, the 65th is refused.
        let mut l = FrameRateLimit::new();
        for _ in 0..FrameRateLimit::BURST {
            assert!(l.charge(), "burst frame must be allowed");
        }
        assert!(!l.charge(), "frame beyond the burst must be refused");
    }

    #[test]
    fn rate_limit_refills_sustained_rate() {
        // #148/#153: 10 tokens/s — after exhausting the burst, 100 ms
        // buys exactly one more frame, not two. #248: injected time
        // (charge_at), no real sleeps, no private-field mutation.
        let t0 = std::time::Instant::now();
        let mut l = FrameRateLimit::new();
        for _ in 0..FrameRateLimit::BURST {
            assert!(l.charge_at(t0));
        }
        assert!(!l.charge_at(t0));
        let after_100ms = t0 + std::time::Duration::from_millis(100);
        assert!(l.charge_at(after_100ms), "100 ms refills one token at 10/s");
        assert!(!l.charge_at(after_100ms), "the refilled token is spent");
        // A full second since the last charge refills ten tokens.
        let after_1s = after_100ms + std::time::Duration::from_secs(1);
        for _ in 0..10 {
            assert!(l.charge_at(after_1s), "1 s refills ten tokens at 10/s");
        }
        assert!(
            !l.charge_at(after_1s),
            "eleven frames in one second is a flood"
        );
    }

    #[test]
    fn rate_limit_with_custom_limits() {
        // #167: the client data-plane bucket uses knob-driven limits.
        let mut l = FrameRateLimit::with_limits(4, 2.0);
        for _ in 0..4 {
            assert!(l.charge(), "custom burst allowed");
        }
        assert!(!l.charge(), "custom burst exhausted");
        // 500 ms at 2/s refills exactly one token.
        l.last = std::time::Instant::now() - std::time::Duration::from_millis(500);
        assert!(l.charge(), "custom refill rate applies");
        assert!(!l.charge());
    }

    #[test]
    fn rate_limit_never_exceeds_burst() {
        // #148/#153: idle time accumulates at most up to the burst cap.
        let mut l = FrameRateLimit::new();
        for _ in 0..FrameRateLimit::BURST {
            assert!(l.charge());
        }
        l.last = std::time::Instant::now() - std::time::Duration::from_secs(3600);
        for _ in 0..FrameRateLimit::BURST {
            assert!(l.charge(), "an hour idle refills at most the burst");
        }
        assert!(!l.charge(), "the bucket caps at the burst, not above");
    }

    #[test]
    fn header_roundtrip() {
        let mut buf = Vec::new();
        encode_header(0x20, 42, 100, &mut buf);
        assert_eq!(buf.len(), HEADER_LEN);
        assert_eq!(buf[0], WIRE_VERSION);
        let h = decode_header(&buf, MAX_FRAME_PAYLOAD).unwrap();
        assert_eq!(
            h,
            FrameHeader {
                msg_type: 0x20,
                seq: 42,
                payload_len: 100
            }
        );
        assert_eq!(frame_len(&h), HEADER_LEN + 100);
    }

    #[test]
    fn header_checks_version_before_parsing() {
        let mut buf = vec![3u8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            decode_header(&buf, MAX_FRAME_PAYLOAD),
            Err(FrameError::VersionMismatch(3))
        );
        buf[0] = WIRE_VERSION;
        assert!(decode_header(&buf, MAX_FRAME_PAYLOAD).is_ok());
    }

    #[test]
    fn header_enforces_payload_cap() {
        let mut buf = Vec::new();
        encode_header(0x01, 1, 2000, &mut buf);
        assert_eq!(decode_header(&buf, 1000), Err(FrameError::TooLarge(2000)));
        assert!(decode_header(&buf, 2000).is_ok());
    }

    #[test]
    fn header_truncated() {
        assert_eq!(
            decode_header(&[1, 2, 3], MAX_FRAME_PAYLOAD),
            Err(FrameError::TruncatedHeader)
        );
    }

    #[test]
    fn frame_roundtrip() {
        let payload = b"hello";
        let mut buf = Vec::new();
        encode_frame(0x10, 7, payload, &mut buf);
        let h = decode_header(&buf, MAX_FRAME_PAYLOAD).unwrap();
        assert_eq!(h.seq, 7);
        assert_eq!(&buf[HEADER_LEN..frame_len(&h)], payload);
    }

    #[test]
    fn data_frame_roundtrip_and_cap() {
        let mut buf = Vec::new();
        encode_data_frame(b"abc", &mut buf);
        let (consumed, payload) = decode_data_frame(&buf, MAX_FRAME_PAYLOAD).unwrap();
        assert_eq!(consumed, 7);
        assert_eq!(payload, b"abc");
        assert_eq!(decode_data_frame(&buf, 2), Err(FrameError::TooLarge(3)));
        assert_eq!(
            decode_data_frame(&buf[..5], MAX_FRAME_PAYLOAD),
            Err(FrameError::TruncatedPayload)
        );
        assert_eq!(
            decode_data_frame(&buf[..2], MAX_FRAME_PAYLOAD),
            Err(FrameError::TruncatedHeader)
        );
    }

    #[test]
    fn wire_clean_accepts_wellformed_and_rejects_garbage() {
        let hello = Hello {
            capabilities: 1,
            client_id: "stack-a".into(),
        }
        .encode_to_vec();
        assert!(wire_clean(&hello));
        assert!(wire_clean(&[]));
        assert!(!wire_clean(&[0xFF])); // truncated varint key
        assert!(!wire_clean(&[0x0B])); // field 1, wire type 3 (group) — unsupported
        assert!(!wire_clean(&[0x08])); // field 1 varint, missing value
        let mut truncated = hello.clone();
        truncated.truncate(hello.len() - 1);
        assert!(!wire_clean(&truncated));
        // #241 drift fix: oversized keys (field numbers beyond u32, which
        // prost rejects) are fail-closed in ALL walkers now — previously
        // wire_clean missed this check the other two had. Key = 2^32
        // (varint 0x80 0x80 0x80 0x80 0x10), wire type 0, value 1.
        let oversized_key = [0x80, 0x80, 0x80, 0x80, 0x10, 0x01];
        assert!(!wire_clean(&oversized_key));
        assert_eq!(length_delimited_fields(&oversized_key, 1), None);
        assert_eq!(count_fields_capped(&oversized_key, 1, 64), None);
    }

    #[test]
    fn length_delimited_fields_extracts_raw_submessages() {
        // RouteSnapshot { routes: [Route{identity}, Route{identity}] }
        let snap = crate::control::proto::RouteSnapshot {
            routes: vec![
                crate::control::proto::Route::from_key(&crate::RouteKey {
                    port: 443,
                    hostname: Some("a.example.com".into()),
                }),
                crate::control::proto::Route::from_key(&crate::RouteKey {
                    port: 25,
                    hostname: None,
                }),
            ],
        }
        .encode_to_vec();
        assert!(wire_clean(&snap));
        let routes = length_delimited_fields(&snap, 1).expect("clean snapshot walks clean");
        assert_eq!(routes.len(), 2);
        let identities: Vec<_> = routes
            .iter()
            .map(|r| length_delimited_fields(r, 1).expect("clean route")[0])
            .collect();
        assert_eq!(identities.len(), 2);
        // Each raw identity decodes as Identity.
        let id0 = Identity::decode(identities[0]).unwrap();
        assert_eq!(id0.listen_match, "a.example.com");
        assert_eq!(id0.listen_port, 443);
    }

    #[test]
    fn length_delimited_fields_fails_closed() {
        // #179/#204: groups, field zero, truncated and invalid wire types
        // must yield None — partial results let prost decode past them.
        // field 1, wire type 2, len 3, "abc".
        let good: &[u8] = &[0x0a, 0x03, b'a', b'b', b'c'];
        assert_eq!(
            length_delimited_fields(good, 1).as_deref(),
            Some(&[&b"abc"[..]][..])
        );

        // Empty group (start+end) before a valid field.
        let mut grouped = vec![0x0b, 0x0c]; // field 1, wire 3 / wire 4
        grouped.extend_from_slice(good);
        assert_eq!(length_delimited_fields(&grouped, 1), None);

        // Field zero.
        assert_eq!(length_delimited_fields(&[0x00, 0x01], 1), None);

        // Truncated length-delimited field.
        let mut truncated = good.to_vec();
        truncated.truncate(truncated.len() - 1);
        assert_eq!(length_delimited_fields(&truncated, 1), None);

        // Invalid wire type 6.
        assert_eq!(length_delimited_fields(&[0x0e, 0x00], 1), None);

        // Oversized key: varint-encoded u64::MAX (> u32::MAX).
        let mut big = vec![0xff; 9];
        big.push(0x01);
        assert_eq!(length_delimited_fields(&big, 1), None);
    }

    #[test]
    fn unknown_content_detection_via_reencode_length() {
        let id = Identity {
            listen_match: "a.example.com".into(),
            listen_port: 443,
        };
        let mut raw = id.encode_to_vec();
        assert!(!reencode_len_differs(&id, &raw));
        // Append an unknown field 15 (varint): key = (15<<3)|0 = 120 = 0x78.
        // Decoding drops the unknown field, so the re-encode is shorter.
        raw.push(0x78);
        raw.push(0x01);
        let decoded = Identity::decode(&raw[..]).unwrap();
        assert!(reencode_len_differs(&decoded, &raw));
        // Non-canonical varint: listen_port 443 = 0xBB 0x03 canonically;
        // overlong encoding 0xBB 0x83 0x00 re-encodes shorter.
        // Identity with only field 2 (listen_port) as an overlong varint
        // for 443 (canonical would be 0xBB 0x03).
        let noncanonical = vec![0x10, 0xBB, 0x83, 0x00];
        assert!(wire_clean(&noncanonical));
        let decoded = Identity::decode(&noncanonical[..]).unwrap();
        assert!(reencode_len_differs(&decoded, &noncanonical));
        // Malformed bytes fail the DECODE (the caller's Route decode), not
        // the length compare — no false "unknown" from garbage.
        assert!(Identity::decode(&[0xFF][..]).is_err());
    }

    /// Fuzz entry point (#100): arbitrary bytes must never panic the
    /// walker/decoder — only clean Err/Ok outcomes.
    #[test]
    fn fuzz_walker_never_panics() {
        let mut state = 0x12345678u64;
        let mut next = move || {
            // xorshift64 — deterministic, no external rng dependency.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 0..64usize {
            for _ in 0..200 {
                let buf: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
                let _ = wire_clean(&buf);
                let _ = length_delimited_fields(&buf, 1);
                let _ = count_fields_capped(&buf, 1, 64);
                if let Ok(id) = Identity::decode(&buf[..]) {
                    let _ = reencode_len_differs(&id, &buf);
                }
                let _ = decode_header(&buf, MAX_FRAME_PAYLOAD);
                let _ = decode_data_frame(&buf, MAX_FRAME_PAYLOAD);
                let _ = crate::control::proto::decode_message(0x20, &buf);
            }
        }
    }

    /// #122: overflowing varints and lengths must be rejected cleanly —
    /// no silent wrap, no debug-build panic, no non-progress loop.
    #[test]
    fn walker_rejects_overflow_cleanly() {
        // 10-byte varint whose 10th byte payload exceeds 1 overflows u64
        // (prost rejects these; the walker must too).
        let overflow_value = vec![
            0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ];
        assert!(!wire_clean(&overflow_value));
        assert_eq!(length_delimited_fields(&overflow_value, 1), None);

        // A full-range varint (u64::MAX: 9× 0xff + 0x01) IS valid.
        let max_varint = vec![
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        assert!(wire_clean(&max_varint));

        // Length-delimited field with length = u64::MAX: the old
        // unchecked `p + len` panicked in debug / wrapped in release.
        let huge_len = vec![
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        assert!(!wire_clean(&huge_len));
        assert_eq!(length_delimited_fields(&huge_len, 1), None);
        assert_eq!(count_fields_capped(&huge_len, 1, 10), None);

        // Fixed64/fixed32 running past the end must not wrap either.
        let short_fixed64 = vec![0x09, 0x00, 0x00];
        assert!(!wire_clean(&short_fixed64));
        assert_eq!(length_delimited_fields(&short_fixed64, 1), None);
    }

    #[test]
    fn count_fields_capped_counts_and_bails_early() {
        // RouteSnapshot with 3 empty routes: 0a 00 repeated.
        let snap = vec![0x0a, 0x00, 0x0a, 0x00, 0x0a, 0x00];
        assert_eq!(count_fields_capped(&snap, 1, 10), Some(3));
        assert_eq!(count_fields_capped(&snap, 1, 3), Some(3));
        assert_eq!(count_fields_capped(&snap, 1, 2), None, "bails over cap");
        assert_eq!(count_fields_capped(&snap, 2, 10), Some(0), "other field");
        assert_eq!(count_fields_capped(&[], 1, 10), Some(0));
        // #179: malformed trailing bytes fail closed before decoding.
        assert_eq!(count_fields_capped(&[0x0a, 0x00, 0xff], 1, 10), None);
        // Overflow-safe: a huge length varint must not wrap the arithmetic.
        let huge = vec![
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        assert_eq!(count_fields_capped(&huge, 1, 10), None);
    }

    #[test]
    fn count_fields_capped_fails_closed_on_groups_and_invalid_keys() {
        // #179: an unknown empty group (field 15, start/end) used to stop
        // the raw walk with Some(0). prost skips the group and then decodes
        // every route following it, bypassing the pre-decode cap.
        let mut grouped = vec![0x7b, 0x7c];
        grouped.extend([0x0a, 0x00].repeat(300));
        assert_eq!(count_fields_capped(&grouped, 1, 256), None);
        assert!(!wire_clean(&grouped));

        // Groups after valid fields fail closed too; no partial count escapes.
        let mut trailing_group = [0x0a, 0x00].repeat(3);
        trailing_group.extend([0x7b, 0x7c]);
        assert_eq!(count_fields_capped(&trailing_group, 1, 256), None);

        // Field zero and reserved wire types 6/7 are rejected, as is an
        // unmatched end-group marker.
        for invalid in [&[0x00][..], &[0x0e][..], &[0x0f][..], &[0x7c][..]] {
            assert_eq!(count_fields_capped(invalid, 1, 256), None);
        }
    }
}
