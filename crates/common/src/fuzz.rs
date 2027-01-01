//! Seeded fuzz tests over the wire-format seams.
//!
//! Every run explores fresh inputs: the master seed defaults to the
//! current time (nanoseconds), so each CI run and each local run tests
//! different bytes. The seed is printed at test start; a failing test
//! shows it in its output (cargo displays failing tests' output).
//!
//! Reproduce a run: `JUMAR_FUZZ_SEED=<master> cargo test -p jumar-common
//! fuzz -- --nocapture` — the master seed is initialized once per test
//! process (env override, else one clock read) and all targets derive
//! their streams from it, so a single variable reproduces everything.
//!
//! The differential targets assert the walker/prost agreement invariant:
//! whenever the raw walker accepts an input (fail-closed walk, count
//! within cap) AND prost decodes it, both must report the same
//! structure. A disagreement is a cap-bypass bug.
//! Walker rejection or prost rejection alone is safe (production
//! fail-closes on both paths) and not asserted.

use crate::control::frame;
use crate::control::proto::{Identity, Rejected, Route, RouteSnapshot, SnapshotAck};
use crate::headers::read_headers;
use prost::Message as _;
use std::time::Duration;

/// Iterations per target. Bounded so the test job stays fast; with
/// time-based seeds, breadth comes from many runs, not one long run.
const ITERATIONS: u64 = 20_000;
const HEADERS_ITERATIONS: u64 = 2_000;
/// The minimum hard snapshot cap (4× soft, min 256) — core.rs derives
/// the real one from config; the invariant holds for any cap.
const SNAPSHOT_CAP: usize = 256;

// ---------------------------------------------------------------------------
// Seed + PRNG + rendering helpers — shared with the client's fuzz module
// via include! (the git_info.rs precedent), so the logic lives in exactly
// one place.
// ---------------------------------------------------------------------------

include!("../../build-support/fuzz.rs");

// ---------------------------------------------------------------------------
// Input generation: structured protobuf-ish, pure random, mutated-valid
// ---------------------------------------------------------------------------

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn gen_varint(rng: &mut Rng, out: &mut Vec<u8>) {
    push_varint(out, rng.next_u64());
    match rng.below(16) {
        // overlong but value-preserving encoding (non-canonical)
        0 => {
            let last = out.len() - 1;
            out[last] |= 0x80;
            out.push(0x00);
        }
        // dangling continuation byte (truncated varint)
        1 => out.push(0x80),
        _ => {}
    }
}

fn gen_payload(rng: &mut Rng, depth: usize) -> Vec<u8> {
    match rng.below(6) {
        0..=1 if depth > 0 => {
            // nested message bytes
            let mut v = Vec::new();
            for _ in 0..rng.below(4) {
                gen_field(rng, &mut v, depth - 1);
            }
            v
        }
        2 => (0..rng.below(32)).map(|_| rng.byte()).collect(),
        3 => {
            // valid UTF-8
            let s = format!("h{}.example.com", rng.below(1000));
            s.into_bytes()
        }
        4 => vec![0xFF, 0xFE, 0x80 | rng.byte()], // invalid UTF-8
        _ => (0..rng.below(16)).map(|_| rng.byte()).collect(),
    }
}

fn gen_field(rng: &mut Rng, out: &mut Vec<u8>, depth: usize) {
    let number: u64 = match rng.below(10) {
        0 => 0,                                     // field zero
        1 => 1,                                     // the route/identity field
        2 => 2,                                     // the rejected field
        3 => 1 + rng.below(4),                      // small unknown
        4 => u32::MAX as u64,                       // boundary key
        5 => u32::MAX as u64 + 1 + rng.below(1000), // key > u32::MAX
        _ => 1 + rng.below(64),
    };
    let wire: u64 = match rng.below(12) {
        0..=4 => 2,            // length-delimited (most common)
        5..=6 => 0,            // varint
        7 => 1,                // fixed64
        8 => 5,                // fixed32
        9 => 3,                // start group (walker must reject)
        10 => 4,               // end group
        _ => 6 + rng.below(2), // invalid wire types
    };
    push_varint(out, (number << 3) | wire);
    match wire {
        0 => gen_varint(rng, out),
        1 => out.extend_from_slice(&rng.next_u64().to_le_bytes()),
        5 => out.extend_from_slice(&(rng.next_u64() as u32).to_le_bytes()),
        2 => {
            let payload = gen_payload(rng, depth);
            if rng.below(8) == 0 {
                // lying length: larger than the payload (truncated input)
                push_varint(out, payload.len() as u64 + 1 + rng.below(64));
            } else {
                push_varint(out, payload.len() as u64);
            }
            out.extend_from_slice(&payload);
        }
        _ => {} // groups/invalid wire types: walker rejects at the key
    }
}

/// Which valid message a mutated input is derived from.
#[derive(Clone, Copy)]
enum Kind {
    Snapshot,
    Ack,
    Route,
}

fn valid_message(rng: &mut Rng, kind: Kind) -> Vec<u8> {
    let route = |rng: &mut Rng| Route {
        identity: Some(Identity {
            listen_match: format!("h{}.example.com", rng.below(1000)),
            listen_port: 1 + rng.below(65535) as u32,
        }),
    };
    match kind {
        Kind::Snapshot => {
            let routes = (0..rng.below(4)).map(|_| route(rng)).collect();
            RouteSnapshot { routes }.encode_to_vec()
        }
        Kind::Ack => {
            let accepted = (0..rng.below(3)).map(|_| route(rng)).collect();
            let rejected = (0..rng.below(3))
                .map(|_| crate::control::proto::Rejected {
                    identity: Some(route(rng)),
                    code: rng.below(10) as i32,
                    detail: format!("d{}", rng.below(100)),
                })
                .collect();
            SnapshotAck { accepted, rejected }.encode_to_vec()
        }
        Kind::Route => route(rng).encode_to_vec(),
    }
}

fn mutated_valid(rng: &mut Rng, kind: Kind) -> Vec<u8> {
    let mut buf = valid_message(rng, kind);
    match rng.below(5) {
        0 => {
            if !buf.is_empty() {
                let i = rng.below(buf.len() as u64) as usize;
                buf[i] ^= 1 << rng.below(8);
            }
        }
        1 => {
            let n = rng.below(buf.len() as u64 + 1) as usize;
            buf.truncate(n);
        }
        2 => {
            let i = rng.below(buf.len() as u64 + 1) as usize;
            let ins: Vec<u8> = (0..rng.below(8)).map(|_| rng.byte()).collect();
            drop(buf.splice(i..i, ins));
        }
        3 if !buf.is_empty() => {
            let i = rng.below(buf.len() as u64) as usize;
            let j = i + rng.below((buf.len() - i) as u64 + 1) as usize;
            let chunk: Vec<u8> = buf[i..j].to_vec();
            let at = rng.below(buf.len() as u64 + 1) as usize;
            drop(buf.splice(at..at, chunk));
        }
        _ => {}
    }
    buf
}

fn gen_buffer(rng: &mut Rng, kind: Kind) -> Vec<u8> {
    match rng.below(10) {
        0..=5 => {
            // structured: 0..8 fields
            let mut out = Vec::new();
            for _ in 0..rng.below(9) {
                gen_field(rng, &mut out, 2);
            }
            out
        }
        6..=7 => (0..rng.below(65)).map(|_| rng.byte()).collect(),
        _ => mutated_valid(rng, kind),
    }
}

// ---------------------------------------------------------------------------
// Target 1+2: snapshot / snapshot-ack cap agreement (walker vs prost)
// ---------------------------------------------------------------------------

#[test]
fn snapshot_cap_agrees_with_prost() {
    let master = master_seed();
    banner("snapshot_cap", master);
    let mut rng = Rng::new(master ^ 0x5EED_0001);
    let mut asserted = 0u64;
    for i in 0..ITERATIONS {
        let buf = gen_buffer(&mut rng, Kind::Snapshot);
        let walker = frame::count_fields_capped(&buf, 1, SNAPSHOT_CAP);
        let decoded = RouteSnapshot::decode(buf.as_slice());
        if let (Some(n), Ok(snap)) = (walker, decoded) {
            asserted += 1;
            assert_eq!(
                n,
                snap.routes.len(),
                "walker/prost route-count disagreement: iteration={i} \
                 master_seed={master} input={}",
                show(&buf)
            );
        }
    }
    assert!(
        asserted > 100,
        "generator went vacuous: only {asserted} agreement checks in {ITERATIONS} \
         iterations (master_seed={master})"
    );
}

#[test]
fn snapshot_ack_cap_agrees_with_prost() {
    let master = master_seed();
    banner("snapshot_ack_cap", master);
    let mut rng = Rng::new(master ^ 0x5EED_0002);
    let mut asserted = 0u64;
    for i in 0..ITERATIONS {
        let buf = gen_buffer(&mut rng, Kind::Ack);
        let w_accepted = frame::count_fields_capped(&buf, 1, SNAPSHOT_CAP);
        let w_rejected = frame::count_fields_capped(&buf, 2, SNAPSHOT_CAP);
        let decoded = SnapshotAck::decode(buf.as_slice());
        if let (Some(a), Some(r), Ok(ack)) = (w_accepted, w_rejected, decoded) {
            asserted += 1;
            assert_eq!(
                a,
                ack.accepted.len(),
                "walker/prost accepted-count disagreement: iteration={i} \
                 master_seed={master} input={}",
                show(&buf)
            );
            assert_eq!(
                r,
                ack.rejected.len(),
                "walker/prost rejected-count disagreement: iteration={i} \
                 master_seed={master} input={}",
                show(&buf)
            );
        }
    }
    assert!(
        asserted > 100,
        "generator went vacuous: only {asserted} agreement checks in {ITERATIONS} \
         iterations (master_seed={master})"
    );
}

/// A deterministic minimal Route for the boundary cases below.
fn boundary_route(i: usize) -> Route {
    Route {
        identity: Some(Identity {
            listen_match: format!("h{i}.example.com"),
            listen_port: 1 + i as u32,
        }),
    }
}

/// The random generator never reaches the cap (0..3 routes per
/// message), so the security-critical pre-decode bailout at
/// SNAPSHOT_CAP is exercised here deterministically: cap-1, cap and
/// cap+1 entries for the snapshot and both ACK collections. On each
/// side of the boundary the walker and prost must agree — and over
/// the cap the walker must bail out (None) while prost still decodes,
/// which is exactly the path production relies on to reject oversized
/// snapshots before decoding.
#[test]
fn snapshot_cap_boundary_cases() {
    let master = master_seed();
    banner("snapshot_cap_boundary", master);
    for n in [SNAPSHOT_CAP - 1, SNAPSHOT_CAP, SNAPSHOT_CAP + 1] {
        let expected = if n <= SNAPSHOT_CAP { Some(n) } else { None };

        // snapshot routes (field 1)
        let buf = RouteSnapshot {
            routes: (0..n).map(boundary_route).collect(),
        }
        .encode_to_vec();
        let walker = frame::count_fields_capped(&buf, 1, SNAPSHOT_CAP);
        let decoded = RouteSnapshot::decode(buf.as_slice()).expect("prost decodes any count");
        assert_eq!(decoded.routes.len(), n, "prost route count (n={n})");
        assert_eq!(
            walker, expected,
            "snapshot walker count at the boundary (n={n}, master_seed={master})"
        );

        // ack accepted (field 1)
        let buf = SnapshotAck {
            accepted: (0..n).map(boundary_route).collect(),
            rejected: Vec::new(),
        }
        .encode_to_vec();
        let walker = frame::count_fields_capped(&buf, 1, SNAPSHOT_CAP);
        let decoded = SnapshotAck::decode(buf.as_slice()).expect("prost decodes any count");
        assert_eq!(decoded.accepted.len(), n, "prost accepted count (n={n})");
        assert_eq!(
            walker, expected,
            "ack accepted walker count at the boundary (n={n}, master_seed={master})"
        );

        // ack rejected (field 2)
        let buf = SnapshotAck {
            accepted: Vec::new(),
            rejected: (0..n)
                .map(|i| Rejected {
                    identity: Some(boundary_route(i)),
                    code: 1,
                    detail: format!("d{i}"),
                })
                .collect(),
        }
        .encode_to_vec();
        let walker = frame::count_fields_capped(&buf, 2, SNAPSHOT_CAP);
        let decoded = SnapshotAck::decode(buf.as_slice()).expect("prost decodes any count");
        assert_eq!(decoded.rejected.len(), n, "prost rejected count (n={n})");
        assert_eq!(
            walker, expected,
            "ack rejected walker count at the boundary (n={n}, master_seed={master})"
        );
    }
}

// ---------------------------------------------------------------------------
// Target 3: identity walk agreement (Route field 1 vs prost)
// ---------------------------------------------------------------------------

#[test]
fn identity_walk_agrees_with_prost() {
    let master = master_seed();
    banner("identity_walk", master);
    let mut rng = Rng::new(master ^ 0x5EED_0003);
    let mut asserted = 0u64;
    for i in 0..ITERATIONS {
        let buf = gen_buffer(&mut rng, Kind::Route);
        let list = frame::length_delimited_fields(&buf, 1);
        let decoded = Route::decode(buf.as_slice());
        if let (Some(list), Ok(route)) = (list, decoded) {
            asserted += 1;
            match list.len() {
                0 => assert!(
                    route.identity.is_none(),
                    "walker saw no identity but prost decoded one: iteration={i} \
                     master_seed={master} input={}",
                    show(&buf)
                ),
                1 => {
                    // the one raw occurrence must be exactly what prost decoded
                    let expected = Identity::decode(list[0]).ok();
                    assert_eq!(
                        route.identity,
                        expected,
                        "walker/prost identity disagreement: iteration={i} \
                         master_seed={master} input={}",
                        show(&buf)
                    );
                }
                // duplicates: production rejects them outright
                // (server.rs parse_snapshot); prost merge semantics are
                // deliberately not asserted here.
                _ => {}
            }
        }
    }
    assert!(
        asserted > 100,
        "generator went vacuous: only {asserted} agreement checks in {ITERATIONS} \
         iterations (master_seed={master})"
    );
}

// ---------------------------------------------------------------------------
// Target 4: data-frame caps hold on arbitrary input
// ---------------------------------------------------------------------------

fn gen_data_frame_input(rng: &mut Rng) -> Vec<u8> {
    let len: u32 = match rng.below(8) {
        0 => 0,
        1 => 1 + rng.below(16) as u32,
        2 => u32::MAX,
        3 => 4096,
        4 => 4097,
        _ => rng.next_u64() as u32,
    };
    let mut out = len.to_le_bytes().to_vec();
    let payload_len = match rng.below(4) {
        0 => len as usize,                                             // exact
        1 => (len as usize).saturating_sub(1 + rng.below(8) as usize), // truncated
        2 => len as usize + rng.below(8) as usize,                     // trailing bytes
        _ => rng.below(64) as usize,                                   // unrelated
    }
    .min(256); // bound allocation; huge lengths still exercise the caps
    out.extend((0..payload_len).map(|_| rng.byte()));
    out
}

#[test]
fn data_frame_caps_hold() {
    let master = master_seed();
    banner("data_frame", master);
    let mut rng = Rng::new(master ^ 0x5EED_0004);
    let mut accepted = 0u64;
    let mut rejected = 0u64;
    for i in 0..ITERATIONS {
        let buf = gen_data_frame_input(&mut rng);
        let max = [0u32, 1, 64, 4096, u32::MAX][rng.below(5) as usize];
        // Expected acceptance is fully derivable from the generated
        // input: Ok iff the declared length fits the cap AND the
        // payload bytes are actually present (decode_data_frame's
        // exact contract).
        let declared = u32::from_le_bytes(buf[0..4].try_into().expect("4 length bytes"));
        let present = buf.len() - 4;
        let expect_ok = declared <= max && present >= declared as usize;
        match frame::decode_data_frame(&buf, max) {
            Ok((consumed, payload)) => {
                accepted += 1;
                assert!(
                    expect_ok,
                    "accepted but expected rejection: iteration={i} master_seed={master} \
                     input={}",
                    show(&buf)
                );
                assert!(consumed <= buf.len(), "iteration={i} master_seed={master}");
                assert_eq!(
                    consumed,
                    4 + payload.len(),
                    "iteration={i} master_seed={master}"
                );
                assert!(
                    payload.len() <= max as usize,
                    "cap exceeded: iteration={i} master_seed={master} input={}",
                    show(&buf)
                );
                assert_eq!(
                    payload,
                    &buf[4..consumed],
                    "iteration={i} master_seed={master}"
                );
            }
            Err(_) => {
                rejected += 1;
                assert!(
                    !expect_ok,
                    "rejected but expected acceptance: iteration={i} master_seed={master} \
                     input={}",
                    show(&buf)
                );
            }
        }
    }
    assert!(
        accepted > 100,
        "generator went vacuous on accepted frames: only {accepted} in {ITERATIONS} \
         iterations (master_seed={master})"
    );
    assert!(
        rejected > 100,
        "generator went vacuous on rejected frames: only {rejected} in {ITERATIONS} \
         iterations (master_seed={master})"
    );
}

// ---------------------------------------------------------------------------
// Target 5: read_headers caps + terminator handling on arbitrary input
// ---------------------------------------------------------------------------

/// AsyncRead that returns random small chunks — exercises terminator
/// detection across read boundaries (the classic straddle bug).
struct Chunked<'a> {
    data: &'a [u8],
    pos: usize,
    next: usize,
    rng: Rng,
}

impl<'a> Chunked<'a> {
    fn new(data: &'a [u8], mut rng: Rng) -> Self {
        let next = 1 + rng.below(7) as usize;
        Self {
            data,
            pos: 0,
            next,
            rng,
        }
    }
}

impl tokio::io::AsyncRead for Chunked<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() || buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let n = self
            .next
            .min(self.data.len() - self.pos)
            .min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.next = 1 + self.rng.below(7) as usize;
        std::task::Poll::Ready(Ok(()))
    }
}

fn gen_header_input(rng: &mut Rng, cap: usize) -> Vec<u8> {
    let len = rng.below((cap * 2 + 16) as u64) as usize;
    let mut out: Vec<u8> = (0..len)
        .map(|_| match rng.below(8) {
            0 => b'\r',
            1 => b'\n',
            _ => rng.byte(),
        })
        .collect();
    if rng.below(2) == 0 && !out.is_empty() {
        // inject a terminator at a random position (possibly truncated)
        let at = rng.below(out.len() as u64) as usize;
        let t = b"\r\n\r\n";
        let end = (at + 4).min(out.len());
        out[at..end].copy_from_slice(&t[..end - at]);
    }
    out
}

#[tokio::test]
async fn read_headers_caps_hold() {
    let master = master_seed();
    banner("read_headers", master);
    let mut rng = Rng::new(master ^ 0x5EED_0005);
    let mut accepted = 0u64;
    let mut rejected = 0u64;
    for i in 0..HEADERS_ITERATIONS {
        let cap = [16usize, 64, 256, 4096][rng.below(4) as usize];
        let buf = gen_header_input(&mut rng, cap);
        // First terminator end position in the generated bytes. The
        // Chunked reader delivers at most 7 bytes per read, so a read
        // overshoots the terminator by at most 6 bytes:
        // - no terminator in the input  -> Err (EOF/Closed or TooLarge)
        // - terminator ends beyond cap   -> Err (TooLarge)
        // - terminator ends within cap   -> Ok at exactly that end;
        //   pipelined bytes sharing the final read are preserved for
        //   the next protocol layer, so the buffer can reach cap+1
        let term_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        let mut reader = Chunked::new(&buf, Rng::new(rng.next_u64()));
        match read_headers(&mut reader, Duration::from_secs(30), cap).await {
            Ok((got, end)) => {
                accepted += 1;
                assert!(end <= got.len(), "iteration={i} master_seed={master}");
                // The buffer bound is cap+1 by construction (reads are
                // capped at cap+1-len): on Ok the header block ends
                // within the cap, but pipelined post-header bytes
                // sharing the final read are preserved.
                assert!(
                    got.len() <= cap + 1,
                    "cap exceeded on Ok: iteration={i} master_seed={master} input={}",
                    show(&buf)
                );
                assert!(end >= 4, "iteration={i} master_seed={master}");
                assert_eq!(
                    &got[end - 4..end],
                    b"\r\n\r\n",
                    "terminator mismatch: iteration={i} master_seed={master} input={}",
                    show(&buf)
                );
                let e = term_end.expect("Ok implies a terminator in the input");
                if e + 7 <= cap {
                    assert_eq!(
                        end,
                        e,
                        "terminator end mismatch: iteration={i} master_seed={master} input={}",
                        show(&buf)
                    );
                }
            }
            Err(_) => {
                rejected += 1;
                if let Some(e) = term_end {
                    assert!(
                        e > cap || e + 7 > cap,
                        "rejected although the terminator ends comfortably under the cap: \
                         iteration={i} master_seed={master} cap={cap} end={e} input={}",
                        show(&buf)
                    );
                }
            }
        }
    }
    assert!(
        accepted > 50,
        "generator went vacuous on accepted headers: only {accepted} in {HEADERS_ITERATIONS} \
         iterations (master_seed={master})"
    );
    assert!(
        rejected > 50,
        "generator went vacuous on rejected headers: only {rejected} in {HEADERS_ITERATIONS} \
         iterations (master_seed={master})"
    );
}

// ---------------------------------------------------------------------------
// Target: the walker/decoder never panics on arbitrary bytes
// ---------------------------------------------------------------------------

/// Fuzz entry point: arbitrary bytes must never panic the
/// walker/decoder — only clean Err/Ok outcomes. (Moved here from
/// frame.rs: the old fixed-seed xorshift overlapped the seeded targets
/// above; it now draws from the same master seed.)
#[test]
fn fuzz_walker_never_panics() {
    let master = master_seed();
    banner("walker", master);
    let mut rng = Rng::new(master ^ 0x5EED_0006);
    for len in 0..64usize {
        for _ in 0..200 {
            let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            let _ = frame::wire_clean(&buf);
            let _ = frame::length_delimited_fields(&buf, 1);
            let _ = frame::count_fields_capped(&buf, 1, 64);
            if let Ok(id) = Identity::decode(&buf[..]) {
                let _ = frame::reencode_len_differs(&id, &buf);
            }
            let _ = frame::decode_header(&buf, frame::MAX_FRAME_PAYLOAD);
            let _ = frame::decode_data_frame(&buf, frame::MAX_FRAME_PAYLOAD);
            let _ = crate::control::proto::decode_message(0x20, &buf);
        }
    }
}
