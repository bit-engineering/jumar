//! Self-update for bare-metal installs.
//!
//! Downloads the latest release binary from GitHub, verifies it against
//! the release checksums, and atomically replaces the own executable.
//! Docker images update by pulling a newer tag instead — this is for
//! binary installs only.
//!
//! an update that crosses a breaking line (docs/PROTOCOL.md
//! versioning: pre-1.0 `0.a.b` with `a` the breaking line, from 1.0 the
//! major version) is refused unless `--force` is given.

use std::io::{Read, Write};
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
    /// The update crosses a breaking line and `--force` was not given
    /// refused; the caller prints breaking_refusal_message() and
    /// exits non-zero.
    RefusedBreaking {
        from: String,
        to: String,
        url: String,
    },
}

/// Failure classes of the self-update layer: callers can match on
/// the variant instead of matching error strings. Display carries
/// context only — the cause travels in `source` and the caller prints
/// the chain via `logging::error_chain`.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// No release binaries are published for this platform.
    #[error("{0}")]
    UnsupportedPlatform(String),
    /// Network fetch/parse failure (release JSON, asset download).
    /// `source` keeps the typed cause (ureq, serde_json, io error).
    #[error("{message}")]
    Network {
        message: String,
        #[source]
        source: Option<crate::BoxError>,
    },
    /// The release response was malformed (missing tag/assets/asset URL).
    #[error("{0}")]
    Release(String),
    /// Checksum verification failed or the checksum file was malformed.
    /// `source` carries the typed cause where one exists (UTF-8 error).
    #[error("{message}")]
    Checksum {
        message: String,
        #[source]
        source: Option<crate::BoxError>,
    },
    /// Writing/replacing the local binary failed. `source` keeps the
    /// typed io error.
    #[error("{message}")]
    Install {
        message: String,
        #[source]
        source: Option<crate::BoxError>,
    },
}

impl UpdateError {
    fn network(message: String) -> Self {
        Self::Network {
            message,
            source: None,
        }
    }

    fn checksum(message: String) -> Self {
        Self::Checksum {
            message,
            source: None,
        }
    }

    fn install(message: String) -> Self {
        Self::Install {
            message,
            source: None,
        }
    }

    /// Attach the typed cause; Display stays context-only.
    fn caused_by(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        match &mut self {
            Self::Network { source, .. }
            | Self::Checksum { source, .. }
            | Self::Install { source, .. } => *source = Some(Box::new(cause)),
            _ => {}
        }
        self
    }
}

/// Fetch the latest release and replace the own executable if it is newer.
/// `binary` is the release asset prefix, "jumar-server" or "jumar-client".
/// The new binary takes effect on the next start. `force` permits crossing
/// a breaking line; without it the update is refused.
pub fn self_update(binary: &str, force: bool) -> Result<UpdateOutcome, UpdateError> {
    let triple = target_triple().ok_or_else(|| {
        UpdateError::UnsupportedPlatform(format!(
            "no release binaries for {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    })?;
    let release = get_json(&format!(
        "https://api.github.com/repos/{REPO}/releases/latest"
    ))?;
    let tag = release["tag_name"]
        .as_str()
        .ok_or_else(|| UpdateError::Release("release response has no tag_name".to_string()))?;
    let latest = tag.strip_prefix('v').unwrap_or(tag);
    let url = release["html_url"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{REPO}/releases/tag/{tag}"));
    // Only upgrade, never downgrade (a build from main may be ahead of
    // the last tag); refuse crossing a breaking line without --force.
    match decide(latest, VERSION, force) {
        Decision::AlreadyLatest => return Ok(UpdateOutcome::AlreadyLatest),
        Decision::RefuseBreaking => {
            return Ok(UpdateOutcome::RefusedBreaking {
                from: VERSION.to_string(),
                to: latest.to_string(),
                url,
            })
        }
        Decision::Proceed => {}
    }

    let asset_name = format!("{binary}-{triple}");
    let assets = release["assets"]
        .as_array()
        .ok_or_else(|| UpdateError::Release("release response has no assets".to_string()))?;
    let find_url = |name: &str| -> Result<String, UpdateError> {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .and_then(|a| a["browser_download_url"].as_str())
            .map(str::to_string)
            .ok_or_else(|| UpdateError::Release(format!("release {tag} has no asset {name}")))
    };
    let asset_url = find_url(&asset_name)?;
    let checksums_url = find_url(&format!("{asset_name}.sha256"))?;

    let bytes = download(&asset_url)?;
    let checksums = String::from_utf8(download(&checksums_url)?).map_err(|e| {
        UpdateError::checksum(format!("{asset_name}.sha256 is not UTF-8")).caused_by(e)
    })?;
    let expected = checksums
        .split_whitespace()
        .next()
        .ok_or_else(|| UpdateError::checksum(format!("{asset_name}.sha256 is empty")))?;
    let actual = hex(&sha2::Sha256::digest(&bytes));
    if actual != expected {
        return Err(UpdateError::checksum(format!(
            "checksum mismatch for {asset_name}: expected {expected}, got {actual}"
        )));
    }

    // Atomic replace: write next to the own executable (same filesystem),
    // then rename over it — works while the old binary is running on Linux.
    //
    // the temp name is unpredictable (pid + nanoseconds) and
    // the file is created with create_new (O_EXCL) — a local attacker
    // cannot PRE-PLACE a symlink at a predictable path to redirect the
    // write. Scope of the guarantee, stated honestly: create_new guards
    // creation only. An attacker with write access to the install
    // directory can still replace the path between the metadata check
    // and the rename (TOCTOU) — but such an attacker can already replace
    // the executable directly, so the residual race adds no privilege
    // gain. The real requirement is that the install directory is not
    // writable by others; release signing is the supply-chain
    // mitigation (the checksum here comes from the same release as the
    // binary). The result is verified to be a regular file before the
    // rename.
    let exe = std::env::current_exe().map_err(|e| {
        UpdateError::install("cannot locate own executable".to_string()).caused_by(e)
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = exe.with_extension(format!("jumar-new-{}-{nanos}", std::process::id()));
    let write_result = (|| -> Result<(), UpdateError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // create 0600 regardless of umask — under a permissive
        // umask (e.g. 000) or a setgid shared-group install directory the
        // temp file would otherwise be group/other-writable between
        // creation and the chmod, letting a local reader hold a writable
        // descriptor across the rename and rewrite the installed binary.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|e| {
            UpdateError::install(format!("cannot create {}", tmp.display())).caused_by(e)
        })?;
        file.write_all(&bytes).map_err(|e| {
            UpdateError::install(format!("cannot write {}", tmp.display())).caused_by(e)
        })?;
        // final permissions through the OPEN descriptor, before it
        // is dropped — there is no window with umask-derived permissions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|e| {
                    UpdateError::install(format!("cannot chmod {}", tmp.display())).caused_by(e)
                })?;
        }
        drop(file);
        let meta = std::fs::symlink_metadata(&tmp).map_err(|e| {
            UpdateError::install(format!("cannot stat {}", tmp.display())).caused_by(e)
        })?;
        if !meta.file_type().is_file() {
            return Err(UpdateError::install(format!(
                "{} is not a regular file",
                tmp.display()
            )));
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &exe).map_err(|e| {
        UpdateError::install(format!("cannot replace {}", exe.display())).caused_by(e)
    })?;
    Ok(UpdateOutcome::Updated {
        from: VERSION.to_string(),
        to: latest.to_string(),
    })
}

/// Parse "v1.2.3" / "1.2.3" into a comparable tuple. Only clean x.y.z
/// versions compare: trailing components, a trailing dot, or a
/// non-digit component (Rust's integer parse accepts a leading '+')
/// make the version unparseable rather than silently truncated.
fn version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    /// One version component: non-empty ASCII digits only — the same
    /// strictness model.rs documents for port parsing (`u64::from_str`
    /// also accepts a leading '+', which must not parse here).
    fn component(s: &str) -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let mut parts = v.strip_prefix('v').unwrap_or(v).split('.');
    let tuple = (
        component(parts.next()?)?,
        component(parts.next()?)?,
        component(parts.next()?)?,
    );
    parts.next().is_none().then_some(tuple)
}

/// The breaking line of a version per docs/PROTOCOL.md: pre-1.0 `0.a.b`
/// has `a` (the minor) as the line; from 1.0 the major version is the line.
fn breaking_line(v: (u64, u64, u64)) -> u64 {
    if v.0 == 0 {
        v.1
    } else {
        v.0
    }
}

/// Do `latest` and `current` sit on different breaking lines?
///
/// defined in terms of `breaking_line` so the line numbering has
/// one source of truth — plus the scheme-change rule: pre-1.0 (`0.a.b`)
/// and post-1.0 versioning are different schemes, so e.g. 0.1.9 -> 1.0.0
/// crosses even though both map to line 1. (A plain line-number
/// comparison would miss that reachable case.)
fn crosses_breaking_line(latest: (u64, u64, u64), current: (u64, u64, u64)) -> bool {
    breaking_line(latest) != breaking_line(current) || (latest.0 == 0) != (current.0 == 0)
}

enum Decision {
    AlreadyLatest,
    Proceed,
    RefuseBreaking,
}

/// Pure update decision: only clean x.y.z versions compare — anything
/// unparseable on either side (pre-release tags like v0.2.0-rc1, dev builds)
/// is never "newer", so it cannot install an rc over a stable release or
/// downgrade a dev build. Never downgrades; refuses to cross a breaking
/// line unless `force` is given.
fn decide(latest: &str, current: &str, force: bool) -> Decision {
    let (Some(l), Some(c)) = (version_tuple(latest), version_tuple(current)) else {
        return Decision::AlreadyLatest;
    };
    if l <= c {
        return Decision::AlreadyLatest;
    }
    if !force && crosses_breaking_line(l, c) {
        return Decision::RefuseBreaking;
    }
    Decision::Proceed
}

/// The refusal message for a breaking-line crossing without --force.
pub fn breaking_refusal_message(app: &str, from: &str, to: &str, url: &str) -> String {
    let lines = match (version_tuple(from), version_tuple(to)) {
        (Some(f), Some(t)) => format!("breaking line {} -> {}", breaking_line(f), breaking_line(t)),
        _ => "a breaking-line boundary".to_string(),
    };
    format!(
        "refusing to auto-update {app} {from} -> {to}: crosses {lines}.\n\
         Review {url} and re-run with --self-update --force to proceed."
    )
}

fn get_json(url: &str) -> Result<serde_json::Value, UpdateError> {
    let bytes = download(url)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| UpdateError::network(format!("cannot parse {url}")).caused_by(e))
}

fn download(url: &str) -> Result<Vec<u8>, UpdateError> {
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
        .map_err(|e| UpdateError::network(format!("GET {url}")).caused_by(e))?;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut bytes)
        .map_err(|e| UpdateError::network(format!("reading {url}")).caused_by(e))?;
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
        // Only clean x.y.z compares: extra components and trailing
        // dots are rejected, not silently truncated.
        assert_eq!(version_tuple("v0.6.1.0-rc1"), None, "four components");
        assert_eq!(version_tuple("v0.6.1."), None, "trailing dot");
        assert_eq!(version_tuple("v0.6.1-rc1"), None, "suffix on patch");
        // Rust's integer parse accepts a leading '+' — clean x.y.z
        // must not (same trap model.rs documents for ports).
        assert_eq!(version_tuple("v0.4.+1"), None, "plus on patch");
        assert_eq!(version_tuple("v+0.4.1"), None, "plus on major");
        assert_eq!(version_tuple("+0.4.1"), None, "plus without v prefix");
        assert_eq!(version_tuple("v0..1"), None, "empty component");
    }

    #[test]
    fn breaking_line_numbers() {
        // Pre-1.0 `0.a.b`: the minor `a` is the breaking line.
        assert_eq!(breaking_line((0, 2, 1)), 2);
        assert_eq!(breaking_line((0, 3, 0)), 3);
        // From 1.0 the major version is the breaking line.
        assert_eq!(breaking_line((1, 2, 3)), 1);
        assert_eq!(breaking_line((2, 0, 0)), 2);
    }

    #[test]
    fn crosses_breaking_line_matrix() {
        // Same line: feature and bugfix bumps stay within the line.
        assert!(!crosses_breaking_line((0, 2, 2), (0, 2, 1)));
        assert!(!crosses_breaking_line((1, 3, 0), (1, 2, 3)));
        // Breaking crossings.
        assert!(crosses_breaking_line((0, 3, 0), (0, 2, 1))); // 0.2.x -> 0.3.0
        assert!(crosses_breaking_line((1, 0, 0), (0, 9, 9))); // 0.9.x -> 1.0.0
        assert!(crosses_breaking_line((2, 0, 0), (1, 9, 9))); // post-1.0 major bump
                                                              // scheme change with EQUAL line numbers still crosses —
                                                              // 0.1.9 (pre-1.0 line 1) -> 1.0.0 (post-1.0 line 1). A plain
                                                              // breaking_line comparison would miss this reachable case.
        assert!(crosses_breaking_line((1, 0, 0), (0, 1, 9)));
    }

    #[test]
    fn decide_matrix() {
        // Same line, newer: proceed with or without force.
        assert!(matches!(decide("0.2.2", "0.2.1", false), Decision::Proceed));
        assert!(matches!(decide("0.2.2", "0.2.1", true), Decision::Proceed));
        assert!(matches!(decide("1.3.0", "1.2.3", false), Decision::Proceed));
        // Breaking crossing: refused without force, proceeds with force.
        assert!(matches!(
            decide("0.3.0", "0.2.1", false),
            Decision::RefuseBreaking
        ));
        assert!(matches!(decide("0.3.0", "0.2.1", true), Decision::Proceed));
        assert!(matches!(
            decide("1.0.0", "0.9.9", false),
            Decision::RefuseBreaking
        ));
        assert!(matches!(
            decide("2.0.0", "1.9.9", false),
            Decision::RefuseBreaking
        ));
        assert!(matches!(decide("2.0.0", "1.9.9", true), Decision::Proceed));
        // Same version, downgrade, unparseable: fail closed, no update.
        assert!(matches!(
            decide("0.2.1", "0.2.1", false),
            Decision::AlreadyLatest
        ));
        assert!(matches!(
            decide("0.2.0", "0.2.1", false),
            Decision::AlreadyLatest
        ));
        assert!(matches!(
            decide("0.3.0-rc1", "0.2.1", false),
            Decision::AlreadyLatest
        ));
        assert!(matches!(
            decide("0.3.0", "0.3.0-dev", false),
            Decision::AlreadyLatest
        ));
        assert!(matches!(
            decide("gc", "0.2.1", true),
            Decision::AlreadyLatest
        ));
    }

    #[test]
    fn refusal_message_is_clear() {
        let msg = breaking_refusal_message(
            "jumar-server",
            "0.2.1",
            "0.3.0",
            "https://github.com/bit-engineering/jumar/releases/tag/v0.3.0",
        );
        assert!(msg.contains("jumar-server 0.2.1 -> 0.3.0"), "{msg}");
        assert!(msg.contains("breaking line 2 -> 3"), "{msg}");
        assert!(msg.contains("releases/tag/v0.3.0"), "{msg}");
        assert!(msg.contains("--self-update --force"), "{msg}");
    }

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn target_triple_matches_release_assets() {
        // The CI release job publishes exactly these triples.
        #[cfg(target_arch = "x86_64")]
        assert_eq!(target_triple(), Some("x86_64-unknown-linux-gnu"));
    }
}
