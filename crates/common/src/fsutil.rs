//! Capped file reads (#161/#171): a huge or sparse file at a configured
//! path (CA bundle, certificate) must not be read whole into memory on
//! every watcher poll or dial.
//!
//! #193: reads also reject non-regular files BEFORE opening (opening a
//! FIFO for reading blocks until a writer appears) and the async variant
//! bounds the wait, so a stalled filesystem cannot park a watcher or
//! dial task and stop later revocation polls.

use std::io::Read as _;
use std::time::Duration;

/// Cap for PEM / trust-root files (1 MiB, mirrors the server's #161 cap).
pub const MAX_PEM_BYTES: u64 = 1 << 20;

/// #193: bound for every watcher/dial file read — a stalled filesystem
/// must not park the async task awaiting the read indefinitely.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Read a file with a hard size cap: at most `max_bytes + 1` bytes are
/// read; over-cap or unreadable → Err naming the path. Mirror of the
/// server's `read_pem_capped` (#161), shared with the client (#171).
///
/// #193: non-regular files (FIFO, socket, device) are rejected via
/// metadata BEFORE open — opening a FIFO for reading blocks until a
/// writer appears. Metadata follows symlinks, so symlinked CA bundles
/// (common on Linux) keep working.
pub fn read_file_capped(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{path} exceeds the {max_bytes}-byte size cap"));
    }
    Ok(buf)
}

/// #193: async variant of `read_file_capped` for watcher/dial contexts.
/// Uses tokio::fs and bounds the whole read by `READ_TIMEOUT`, so a
/// stalled filesystem returns an error instead of parking the awaiting
/// task — subsequent revocation polls keep running. Non-regular files
/// are rejected before open, exactly like the sync variant.
pub async fn read_file_capped_async(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt as _;
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let read = async {
        let f = tokio::fs::File::open(path)
            .await
            .map_err(|e| format!("cannot open {path}: {e}"))?;
        let mut buf = Vec::new();
        f.take(max_bytes + 1)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("cannot read {path}: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    };
    let buf = tokio::time::timeout(READ_TIMEOUT, read)
        .await
        .map_err(|_| format!("reading {path} timed out after {READ_TIMEOUT:?}"))??;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{path} exceeds the {max_bytes}-byte size cap"));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capped_read_boundaries() {
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("small.pem");
        let big = dir.join("big.pem");
        std::fs::write(&small, vec![b'x'; 100]).unwrap();
        std::fs::write(&big, vec![b'x'; 1000]).unwrap();
        // Under the cap passes; exactly at the cap passes.
        assert_eq!(
            read_file_capped(small.to_str().unwrap(), 1000)
                .unwrap()
                .len(),
            100
        );
        assert!(read_file_capped(big.to_str().unwrap(), 1000).is_ok());
        // Over the cap and missing files are errors naming the path.
        let err = read_file_capped(big.to_str().unwrap(), 500).unwrap_err();
        assert!(err.contains("exceeds"), "over-cap error: {err}");
        assert!(read_file_capped(dir.join("missing").to_str().unwrap(), 500).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn async_variant_matches_sync_boundaries() {
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-async-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("small.pem");
        let big = dir.join("big.pem");
        std::fs::write(&small, vec![b'x'; 100]).unwrap();
        std::fs::write(&big, vec![b'x'; 1000]).unwrap();
        assert_eq!(
            read_file_capped_async(small.to_str().unwrap(), 1000)
                .await
                .unwrap()
                .len(),
            100
        );
        assert!(read_file_capped_async(big.to_str().unwrap(), 1000)
            .await
            .is_ok());
        let err = read_file_capped_async(big.to_str().unwrap(), 500)
            .await
            .unwrap_err();
        assert!(err.contains("exceeds"), "over-cap error: {err}");
        assert!(
            read_file_capped_async(dir.join("missing").to_str().unwrap(), 500)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_is_rejected_without_blocking() {
        // #193 regression: opening a FIFO for reading blocks until a
        // writer appears — both variants must reject it via metadata
        // BEFORE open, so the call returns immediately. The timeout
        // wrapper proves no hang: a blocking open would fail the test.
        let dir = std::env::temp_dir().join(format!("jumar-fsutil-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("ca.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix");
        assert!(status.success());
        let path = fifo.to_str().unwrap().to_string();

        let sync = tokio::task::spawn_blocking(move || read_file_capped(&path, MAX_PEM_BYTES));
        let sync_result = tokio::time::timeout(Duration::from_secs(2), sync)
            .await
            .expect("sync read must not block on a FIFO")
            .unwrap();
        assert!(sync_result.unwrap_err().contains("not a regular file"));

        let async_result = tokio::time::timeout(
            Duration::from_secs(2),
            read_file_capped_async(fifo.to_str().unwrap(), MAX_PEM_BYTES),
        )
        .await
        .expect("async read must not block on a FIFO");
        assert!(async_result.unwrap_err().contains("not a regular file"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
