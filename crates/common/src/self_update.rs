//! Self-update for bare-metal installs (#38).
//!
//! Downloads the latest release binary from GitHub, verifies it against
//! the release checksums, and atomically replaces the own executable.
//! Docker images update by pulling a newer tag instead — this is for
//! binary installs only.

use std::io::Read;
use std::time::Duration;

use sha2::Digest;

use crate::VERSION;

/// GitHub repository hosting the releases.
const REPO: &str = "bit-engineering/jumar";
/// Cap on a single download, so a broken release cannot fill the disk.
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;

/// Release target triple for this platform, if binaries are published for it.
pub fn target_triple() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        _ => None,
    }
}

pub enum UpdateOutcome {
    /// The running version is the latest release (or newer, e.g. a build
    /// from main ahead of the last tag).
    AlreadyLatest,
    Updated {
        from: String,
        to: String,
    },
}

/// Fetch the latest release and replace the own executable if it is newer.
/// `binary` is the release asset prefix, "jumar-server" or "jumar-client".
/// The new binary takes effect on the next start.
pub fn self_update(binary: &str) -> Result<UpdateOutcome, String> {
    let triple = target_triple().ok_or_else(|| {
        format!(
            "no release binaries for {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let release = get_json(&format!(
        "https://api.github.com/repos/{REPO}/releases/latest"
    ))?;
    let tag = release["tag_name"]
        .as_str()
        .ok_or("release response has no tag_name")?;
    let latest = tag.strip_prefix('v').unwrap_or(tag);
    // Only upgrade, never downgrade (a build from main may be ahead of
    // the last tag).
    if !is_newer(latest, VERSION) {
        return Ok(UpdateOutcome::AlreadyLatest);
    }

    let asset_name = format!("{binary}-{triple}");
    let assets = release["assets"]
        .as_array()
        .ok_or("release response has no assets")?;
    let find_url = |name: &str| -> Result<String, String> {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .and_then(|a| a["browser_download_url"].as_str())
            .map(str::to_string)
            .ok_or_else(|| format!("release {tag} has no asset {name}"))
    };
    let asset_url = find_url(&asset_name)?;
    let checksums_url = find_url(&format!("{asset_name}.sha256"))?;

    let bytes = download(&asset_url)?;
    let checksums = String::from_utf8(download(&checksums_url)?)
        .map_err(|e| format!("{asset_name}.sha256 is not UTF-8: {e}"))?;
    let expected = checksums
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("{asset_name}.sha256 is empty"))?;
    let actual = hex(&sha2::Sha256::digest(&bytes));
    if actual != expected {
        return Err(format!(
            "checksum mismatch for {asset_name}: expected {expected}, got {actual}"
        ));
    }

    // Atomic replace: write next to the own executable (same filesystem),
    // then rename over it — works while the old binary is running on Linux.
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let tmp = exe.with_extension("jumar-new");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot chmod {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, &exe).map_err(|e| format!("cannot replace {}: {e}", exe.display()))?;
    Ok(UpdateOutcome::Updated {
        from: VERSION.to_string(),
        to: latest.to_string(),
    })
}

/// Parse "v1.2.3" / "1.2.3" into a comparable tuple.
fn version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let mut parts = v.strip_prefix('v').unwrap_or(v).split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

/// Is `latest` newer than the running `current`? Only clean x.y.z
/// versions compare; anything unparseable on either side (pre-release
/// tags like v0.2.0-rc1, dev-build versions) is never "newer" — the old
/// string-compare fallback could install an rc over a stable release or
/// downgrade a dev build.
fn is_newer(latest: &str, current: &str) -> bool {
    match (version_tuple(latest), version_tuple(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

fn get_json(url: &str) -> Result<serde_json::Value, String> {
    let bytes = download(url)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("cannot parse {url}: {e}"))
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    // Explicit end-to-end timeout (DNS lookup to finished body read): a
    // hung connection or slow-drip server must fail, not hang
    // --self-update indefinitely. Generous enough for the 128 MiB cap.
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(url)
        .header("User-Agent", concat!("jumar/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| format!("GET {url}: {e}"))?;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {url}: {e}"))?;
    Ok(bytes)
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_tuple_parses_tags() {
        assert_eq!(version_tuple("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(version_tuple("1.10.3"), Some((1, 10, 3)));
        assert_eq!(version_tuple("gc"), None);
        assert_eq!(version_tuple("1.2"), None);
    }

    #[test]
    fn is_newer_compares_clean_versions_only() {
        assert!(is_newer("0.3.0", "0.2.0"));
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(!is_newer("0.2.0", "0.2.0")); // same — no update
        assert!(!is_newer("0.2.0", "0.3.0")); // never downgrade
                                              // Pre-release tags never auto-install over a stable release.
        assert!(!is_newer("0.2.0-rc1", "0.2.0"));
        assert!(!is_newer("v0.3.0-rc1", "0.2.0"));
        // Unparseable current (dev build): fail closed, no downgrade.
        assert!(!is_newer("0.2.0", "0.3.0-dev"));
        assert!(!is_newer("gc", "0.2.0"));
    }

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn target_triple_matches_release_assets() {
        // The CI release job publishes exactly these triples (#37).
        #[cfg(target_arch = "x86_64")]
        assert_eq!(target_triple(), Some("x86_64-unknown-linux-gnu"));
    }
}
