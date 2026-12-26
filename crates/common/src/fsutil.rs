//! Capped file reads (#161/#171): a huge or sparse file at a configured
//! path (CA bundle, certificate) must not be read whole into memory on
//! every watcher poll or dial.

use std::io::Read as _;

/// Cap for PEM / trust-root files (1 MiB, mirrors the server's #161 cap).
pub const MAX_PEM_BYTES: u64 = 1 << 20;

/// Read a file with a hard size cap: at most `max_bytes + 1` bytes are
/// read; over-cap or unreadable → Err naming the path. Mirror of the
/// server's `read_pem_capped` (#161), shared with the client (#171).
pub fn read_file_capped(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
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
}
