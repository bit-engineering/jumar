//! Reading HTTP/1.1 header blocks off a stream, shared by the server
//! (control handshake request — visitor HTTP is never parsed on data
//! routes) and the client (control handshake response). One
//! implementation so the deadline and byte-cap hardening cannot drift
//! apart between the two sides (added the cap on one side only).

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};

/// Why reading the header block failed.
#[derive(Debug, PartialEq, Eq)]
pub enum HeaderReadError {
    /// Peer closed the connection or the read errored.
    Closed,
    /// The total deadline expired before the terminator arrived.
    Deadline,
    /// More than `cap` bytes without a complete header block.
    TooLarge,
    /// the timeout overflows the representable Instant range
    /// (`Instant::now() + timeout` would panic). A local
    /// misconfiguration — config validation rejects such values at
    /// startup (MAX_CONFIG_DURATION_SECS); this is defense in depth.
    InvalidTimeout,
}

impl std::fmt::Display for HeaderReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderReadError::Closed => write!(f, "peer closed the connection or the read errored"),
            HeaderReadError::Deadline => write!(f, "the read deadline expired"),
            HeaderReadError::TooLarge => write!(f, "header block exceeded the cap"),
            HeaderReadError::InvalidTimeout => {
                write!(f, "the timeout overflows the representable Instant range")
            }
        }
    }
}

impl std::error::Error for HeaderReadError {}

/// Read until the `\r\n\r\n` header terminator, within one total
/// `timeout` and at most `cap` bytes. Returns the buffer and the offset
/// just past the terminator (bytes after it belong to the next protocol
/// layer — e.g. the first yamux frame, client / server — and must
/// be handed over via `prefixed::PrefixedStream`, not discarded).
///
/// The cap is checked before the terminator, so an over-long block is
/// rejected even when the terminator arrives in the same chunk.
pub async fn read_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
    cap: usize,
) -> Result<(Vec<u8>, usize), HeaderReadError> {
    // checked_add — a config-derived timeout that overflows the
    // representable Instant range must fail closed with an error, not
    // panic the connection task.
    let deadline = match Instant::now().checked_add(timeout) {
        Some(d) => d,
        None => return Err(HeaderReadError::InvalidTimeout),
    };
    // Initial allocation respects caps below one read chunk.
    let mut buf: Vec<u8> = Vec::with_capacity(cap.min(8192));
    // everything before `scanned` was already searched and cannot
    // start a terminator — rescanning the whole buffer after every read
    // would be O(n²) on drip-fed headers.
    let mut scanned = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HeaderReadError::Deadline);
        }
        // Read at most one byte past the cap: an over-cap header must
        // never grow the buffer by a full read chunk (per-handshake
        // memory stays within cap+1). The over-cap decision happens
        // AFTER the terminator search below.
        let room = cap.saturating_add(1).saturating_sub(buf.len());
        if room == 0 {
            return Err(HeaderReadError::TooLarge);
        }
        let mut tmp = [0u8; 8192];
        let take = room.min(tmp.len());
        let n = match tokio::time::timeout(remaining, stream.read(&mut tmp[..take])).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(HeaderReadError::Closed),
            Err(_) => return Err(HeaderReadError::Deadline),
        };
        if n == 0 {
            return Err(HeaderReadError::Closed);
        }
        // Extend first (the read is bounded at cap+1-len), reserving
        // EXACTLY so the Vec capacity — not only the length — stays
        // within cap+1 (amortized doubling would otherwise grow the
        // allocation to ~2× cap); then search: a terminator whose END
        // is within the cap is a valid header even when pipelined
        // post-header bytes share the read — those bytes belong to the
        // next protocol layer, and acceptance must not depend on TCP
        // packetization.
        buf.reserve_exact(n);
        debug_assert!(buf.capacity() <= cap.saturating_add(1));
        buf.extend_from_slice(&tmp[..n]);
        // Search only the new bytes plus a 3-byte overlap: a terminator
        // can straddle the previous read boundary by at most 3 bytes.
        let from = scanned.saturating_sub(3);
        if let Some(p) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + p + 4;
            if end <= cap {
                return Ok((buf, end));
            }
            // The terminator itself ends past the cap: the header
            // block is over the cap.
            return Err(HeaderReadError::TooLarge);
        }
        // No terminator yet: over-cap only when the buffered length
        // itself passed the cap (the +1 probe byte with no in-cap
        // terminator).
        if buf.len() > cap {
            return Err(HeaderReadError::TooLarge);
        }
        scanned = buf.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn clean_terminator_returns_buffer_and_offset() {
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nEXTRA")
            .await
            .unwrap();
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(&buf[..end], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(&buf[end..], b"EXTRA");
    }

    #[tokio::test]
    async fn terminator_split_across_reads() {
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        b.write_all(b"\r\n").await.unwrap();
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(&buf[..end], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[tokio::test]
    async fn drip_fed_byte_by_byte_still_finds_the_terminator() {
        // the scan-offset optimization must find a terminator
        // straddling ANY read boundary. A capacity-1 duplex forces exactly
        // one byte per read, so the \r\n\r\n straddles three boundaries.
        let (mut a, mut b) = tokio::io::duplex(1);
        let header = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let writer = tokio::spawn(async move {
            for &byte in header {
                b.write_all(&[byte]).await.unwrap();
            }
        });
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), 64 * 1024)
            .await
            .unwrap();
        writer.await.unwrap();
        assert_eq!(&buf[..end], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[tokio::test]
    async fn overflowing_timeout_fails_closed_without_panicking() {
        // Instant::now() + timeout panicked on overflow; a
        // config typo (u64::MAX secs) must return an error instead of
        // panicking the connection task.
        let (mut a, _b) = tokio::io::duplex(256);
        let result = read_headers(&mut a, Duration::from_secs(u64::MAX), 64 * 1024).await;
        assert_eq!(result.unwrap_err(), HeaderReadError::InvalidTimeout);
    }

    #[tokio::test]
    async fn cap_exceeded_is_too_large() {
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(&[b'x'; 64]).await.unwrap();
        let err = read_headers(&mut a, Duration::from_secs(5), 32)
            .await
            .unwrap_err();
        assert_eq!(err, HeaderReadError::TooLarge);
    }

    #[tokio::test]
    async fn no_data_before_deadline_is_deadline() {
        let (mut a, _b) = tokio::io::duplex(256);
        let err = read_headers(&mut a, Duration::from_millis(50), 64 * 1024)
            .await
            .unwrap_err();
        assert_eq!(err, HeaderReadError::Deadline);
    }

    #[tokio::test]
    async fn closed_peer_is_closed() {
        let (mut a, b) = tokio::io::duplex(256);
        drop(b);
        let err = read_headers(&mut a, Duration::from_secs(5), 64 * 1024)
            .await
            .unwrap_err();
        assert_eq!(err, HeaderReadError::Closed);
    }

    #[tokio::test]
    async fn header_exactly_at_cap_with_terminator_is_accepted() {
        let (mut a, mut b) = tokio::io::duplex(256);
        let header = b"GET / HTTP/1.1\r\n\r\n"; // 16 bytes
        b.write_all(header).await.unwrap();
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), header.len())
            .await
            .unwrap();
        assert_eq!(&buf[..end], header);
    }

    #[tokio::test]
    async fn one_byte_over_cap_is_rejected_even_with_terminator() {
        let (mut a, mut b) = tokio::io::duplex(256);
        let mut header = b"GET / HTTP/1.1\r\n\r\n".to_vec(); // 16 bytes
        header.insert(0, b'x'); // 17 bytes, terminator still present
        b.write_all(&header).await.unwrap();
        let err = read_headers(&mut a, Duration::from_secs(5), 16)
            .await
            .unwrap_err();
        assert_eq!(err, HeaderReadError::TooLarge);
    }

    #[tokio::test]
    async fn over_cap_header_never_grows_the_buffer_past_cap_plus_one() {
        // A 64 KiB header against a 32-byte cap must be rejected after
        // at most cap+1 bytes are buffered — not after a full 8 KiB
        // read chunk. Observable via the read side: the writer can
        // only have written what the reader consumed plus the duplex
        // buffer; assert the rejection arrives while the writer is
        // still blocked (i.e. the reader stopped consuming early).
        let (mut a, mut b) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            let chunk = [b'x'; 4096];
            let mut written = 0usize;
            loop {
                match b.write(&chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => written += n,
                }
            }
            written
        });
        let err = read_headers(&mut a, Duration::from_secs(5), 32)
            .await
            .unwrap_err();
        assert_eq!(err, HeaderReadError::TooLarge);
        drop(a);
        let written = writer.await.unwrap();
        // 64 (duplex) + at most 33 (cap+1) consumed — far below the
        // 8 KiB a chunk-sized read would have allowed.
        assert!(
            written <= 64 + 33,
            "reader consumed {written} bytes, far past cap+1"
        );
    }

    #[tokio::test]
    async fn terminator_at_cap_with_pipelined_byte_is_accepted() {
        // Regression: the over-cap check ran BEFORE the terminator
        // search, so a valid at-cap header plus one coalesced
        // post-header byte (cap+1 total in one read) was rejected —
        // acceptance depended on TCP packetization.
        let (mut a, mut b) = tokio::io::duplex(256);
        let header = b"GET / HTTP/1.1\r\n\r\n";
        let mut sent = header.to_vec();
        sent.push(b'X'); // one pipelined post-header byte
        b.write_all(&sent).await.unwrap();
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), header.len())
            .await
            .unwrap();
        assert_eq!(&buf[..end], header);
        assert_eq!(&buf[end..], b"X", "the pipelined byte is preserved");
        assert!(
            buf.capacity() <= header.len() + 1,
            "capacity {} must stay within cap+1",
            buf.capacity()
        );
    }

    #[tokio::test]
    async fn near_cap_terminator_with_full_leftover_read_is_accepted() {
        // Same class, deeper leftover: a 13-byte header block inside a
        // cap of 16, with 4 pipelined bytes filling the read to cap+1.
        let (mut a, mut b) = tokio::io::duplex(256);
        let header = b"GET / HTT\r\n\r\n"; // 13 bytes
        let mut sent = header.to_vec();
        sent.extend_from_slice(b"YZ12"); // 17 total = cap+1
        b.write_all(&sent).await.unwrap();
        let (buf, end) = read_headers(&mut a, Duration::from_secs(5), 16)
            .await
            .unwrap();
        assert_eq!(end, header.len());
        assert_eq!(&buf[end..], b"YZ12");
    }
}
