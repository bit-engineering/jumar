//! Capped file reads: a huge or sparse file at a configured
//! path (CA bundle, certificate) must not be read whole into memory on
//! every watcher poll or dial.
//!
//! reads reject non-regular files; the ASYNC variant
//! (`read_file_capped_async`) additionally bounds the whole operation
//! (open + fstat + read) by `READ_TIMEOUT`, so a stalled filesystem
//! cannot park a watcher or dial task and stop later revocation
//! polls. The SYNC variant (`read_file_capped`) has no deadline — it
//! is only for one-shot startup reads where a stall delays startup
//! rather than stopping a running loop. The type check happens via
//! fstat on the OPENED descriptor, not via a metadata call on the
//! path: a FIFO swapped in between a path metadata check and the open
//! (TOCTOU) would block a blocking open forever. On unix the open
//! uses O_NONBLOCK, which never blocks for FIFOs (and is ignored for
//! regular files), so the fstat on the opened descriptor sees the
//! true file type and non-regular files are rejected before any read.
//!
//! Accepted residual: `tokio::time::timeout` bounds the *await* — the
//! awaiting task is never parked — but it cannot cancel an underlying
//! blocking syscall already issued on a blocking thread. A permanently
//! stalled filesystem (e.g. dead NFS) can therefore still accumulate
//! blocked threads at the poll rate; the watcher itself keeps polling
//! and later revocations are not stopped. The server's PEM
//! watcher additionally backs off per slot after repeated timeouts so
//! the accumulation is one parked thread per backoff step, not per
//! poll.

use std::io::Read as _;
use std::time::Duration;

/// Cap for PEM / trust-root files (1 MiB, mirrors the server's cap).
pub const MAX_PEM_BYTES: u64 = 1 << 20;

/// cap for client config files (1 MiB, mirrors MAX_PEM_BYTES) —
/// a huge or sparse file at the config path must not be read whole into
/// memory at startup or on a reload poll. Over-cap reads fail like any
/// other read failure (reload: fail-closed, same as read errors).
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// bound for every watcher/dial file read — a stalled filesystem
/// must not park the async task awaiting the read indefinitely.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure classes of the capped-read layer: callers can match on
/// the variant instead of matching error strings. Display carries
/// context only — the cause travels in `source` and top-level print
/// sites render the chain via `logging::error_chain`.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// An I/O-class failure: open, fstat, or read. `op` names the
    /// failed operation and `source` keeps the OS error typed, so
    /// callers can match on `io::ErrorKind` instead of re-parsing
    /// the message.
    #[error("cannot {op} {path}")]
    Io {
        op: &'static str,
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// The read deadline elapsed (an I/O-class failure, mirroring
    /// `io::ErrorKind::TimedOut`). A distinct variant so a stalled
    /// filesystem is matchable, not only textually different.
    #[error("reading {path} timed out after {after:?}")]
    ReadTimeout { path: String, after: Duration },
    /// The path opened but is not a regular file.
    #[error("{0}")]
    NotRegularFile(String),
    /// The file exceeds the configured size cap.
    #[error("{0}")]
    TooLarge(String),
}

/// Open `path` for reading without ever blocking on a FIFO.
/// On unix O_NONBLOCK makes opening a FIFO succeed immediately (reads
/// would return EAGAIN, but non-regular files are rejected via fstat
/// before any read); for regular files the flag is ignored. On non-unix
/// targets there is no O_NONBLOCK; a metadata pre-check on the path
/// rejects non-regular files before the open (remaining TOCTOU window
/// accepted there — deployment targets are unix).
fn open_nonblocking(path: &str) -> Result<std::fs::File, FsError> {
    // no O_NONBLOCK off unix: a metadata pre-check rejects
    // non-regular files before the open. The remaining TOCTOU window
    // is accepted on these targets — deployment targets are unix,
    // where the opened-descriptor fstat below is authoritative.
    #[cfg(not(unix))]
    {
        let meta = std::fs::metadata(path).map_err(|e| FsError::Io {
            op: "metadata",
            path: path.to_string(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(FsError::NotRegularFile(format!(
                "{path} is not a regular file"
            )));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    opts.open(path).map_err(|e| FsError::Io {
        op: "open",
        path: path.to_string(),
        source: e,
    })
}

/// fstat on the OPENED descriptor: the authoritative type check.
fn opened_file_type(f: &std::fs::File, path: &str) -> Result<(), FsError> {
    let meta = f.metadata().map_err(|e| FsError::Io {
        op: "fstat",
        path: path.to_string(),
        source: e,
    })?;
    if !meta.is_file() {
        return Err(FsError::NotRegularFile(format!(
            "{path} is not a regular file"
        )));
    }
    Ok(())
}

/// Read a file with a hard size cap: at most `max_bytes + 1` bytes are
/// read; over-cap or unreadable → Err naming the path. Mirror of the
/// server's `read_pem_capped`, shared with the client.
///
/// non-regular files (FIFO, socket, device) are rejected via fstat
/// on the opened descriptor after a nonblocking open — no path-metadata
/// TOCTOU window, and opening a FIFO never blocks.
///
/// NO deadline: a stalled filesystem parks the caller. Only for
/// one-shot startup reads — running loops must use
/// [`read_file_capped_async`].
pub fn read_file_capped(path: &str, max_bytes: u64) -> Result<Vec<u8>, FsError> {
    let f = open_nonblocking(path)?;
    opened_file_type(&f, path)?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| FsError::Io {
            op: "read",
            path: path.to_string(),
            source: e,
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(FsError::TooLarge(format!(
            "{path} exceeds the {max_bytes}-byte size cap"
        )));
    }
    Ok(buf)
}

/// async variant of `read_file_capped` for watcher/dial
/// contexts. The whole operation — nonblocking open, fstat on the opened
/// descriptor, capped read — runs inside ONE `READ_TIMEOUT` deadline, so
/// a stalled filesystem returns an error instead of parking the awaiting
/// task and subsequent revocation polls keep running.
pub async fn read_file_capped_async(path: &str, max_bytes: u64) -> Result<Vec<u8>, FsError> {
    use tokio::io::AsyncReadExt as _;
    let read = async {
        // no O_NONBLOCK off unix: the same metadata pre-check as the
        // sync path (see open_nonblocking) rejects non-regular files
        // before the open.
        #[cfg(not(unix))]
        {
            let meta = tokio::fs::metadata(path).await.map_err(|e| FsError::Io {
                op: "metadata",
                path: path.to_string(),
                source: e,
            })?;
            if !meta.is_file() {
                return Err(FsError::NotRegularFile(format!(
                    "{path} is not a regular file"
                )));
            }
        }
        let mut opts = tokio::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NONBLOCK); // inherent method on tokio's OpenOptions
        let f = opts.open(path).await.map_err(|e| FsError::Io {
            op: "open",
            path: path.to_string(),
            source: e,
        })?;
        // fstat on the OPENED descriptor: the type check cannot be
        // raced by swapping the path after a metadata call.
        let meta = f.metadata().await.map_err(|e| FsError::Io {
            op: "fstat",
            path: path.to_string(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(FsError::NotRegularFile(format!(
                "{path} is not a regular file"
            )));
        }
        let mut buf = Vec::new();
        f.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|e| FsError::Io {
                op: "read",
                path: path.to_string(),
                source: e,
            })?;
        Ok::<Vec<u8>, FsError>(buf)
    };
    let buf = tokio::time::timeout(READ_TIMEOUT, read)
        .await
        .map_err(|_| FsError::ReadTimeout {
            path: path.to_string(),
            after: READ_TIMEOUT,
        })??;
    if buf.len() as u64 > max_bytes {
        return Err(FsError::TooLarge(format!(
            "{path} exceeds the {max_bytes}-byte size cap"
        )));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_display_text_is_pinned_and_keeps_the_source() {
        // The Display texts are pinned — operator log lines must not
        // change accidentally; the typed cause is matchable instead of
        // re-parsed.
        let e = FsError::Io {
            op: "open",
            path: "/etc/jumar/server.toml".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"),
        };
        // Display is context-only; the chain carries the OS reason.
        assert_eq!(e.to_string(), "cannot open /etc/jumar/server.toml");
        assert_eq!(
            crate::logging::error_chain(&e),
            "cannot open /etc/jumar/server.toml: no such file"
        );
        let src = std::error::Error::source(&e).expect("io source kept");
        assert_eq!(
            src.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotFound)
        );

        let t = FsError::ReadTimeout {
            path: "/etc/jumar/server.toml".to_string(),
            after: READ_TIMEOUT,
        };
        assert_eq!(
            t.to_string(),
            "reading /etc/jumar/server.toml timed out after 10s"
        );
    }

    #[cfg(unix)]
    #[test]
    fn capped_read_rejects_fifo_without_blocking() {
        // a FIFO at the path must be rejected, not opened
        // (a blocking open would hang until a writer appears). The test
        // itself would hang forever on a regression — run the read on a
        // thread and bound the join.
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let _ = std::fs::remove_file(&fifo);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available");
        assert!(status.success());
        let path = fifo.to_string_lossy().into_owned();
        let handle = std::thread::spawn(move || read_file_capped(&path, MAX_PEM_BYTES));
        let start = std::time::Instant::now();
        let result = handle.join().expect("read thread panicked");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "FIFO open blocked"
        );
        let err = result.unwrap_err();
        // the failure class is matchable, the text unchanged.
        assert!(matches!(err, FsError::NotRegularFile(_)));
        assert!(err.to_string().contains("not a regular file"));
        let _ = std::fs::remove_file(&fifo);
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn capped_read_async_rejects_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-async-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let _ = std::fs::remove_file(&fifo);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available");
        assert!(status.success());
        let path = fifo.to_string_lossy().into_owned();
        let result = read_file_capped_async(&path, MAX_PEM_BYTES).await;
        let err = result.unwrap_err();
        assert!(matches!(err, FsError::NotRegularFile(_)));
        assert!(err.to_string().contains("not a regular file"));
        let _ = std::fs::remove_file(&fifo);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn capped_read_async_reads_regular_file() {
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-reg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ca.pem");
        std::fs::write(&file, b"pem-bytes").unwrap();
        let path = file.to_string_lossy().into_owned();
        let buf = read_file_capped_async(&path, MAX_PEM_BYTES).await.unwrap();
        assert_eq!(buf, b"pem-bytes");
        // Over-cap is rejected.
        assert!(read_file_capped_async(&path, 4).await.is_err());
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir(&dir);
    }
}
