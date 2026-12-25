//! Live config reload (#6): watch the config file and push validated new
//! configs to the main loop, which reconnects with them. The old
//! connection keeps serving in-flight streams until the server's
//! soft-drain retires it.

use jumar_common::logging::{info, warn};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use jumar_common::ClientConfig;

/// What the watcher pushes on the reload channel (#6/#111).
#[derive(Clone)]
pub struct ReloadNotice {
    pub config: ClientConfig,
    /// #111: the CA file's CONTENT changed at the same path — an identity
    /// change even though the config itself is unchanged (revocation
    /// response: an operator replacing ca.pem to remove trust in a CA
    /// must tear the connection down).
    pub ca_content_changed: bool,
}

/// How often the config file is checked for changes (#6). Operator-driven
/// changes are rare; a few seconds of pickup delay is fine.
const CONFIG_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// mtime state of the watcher. A failed load does NOT advance `last_ok`:
/// a writer may save in several steps, and the intermediate partial file
/// must not stick — the completed file (new mtime) is retried. A failed
/// mtime is remembered in `last_failed` so a genuinely invalid config is
/// logged once, not every poll.
#[derive(Default)]
struct WatchState {
    last_ok: Option<SystemTime>,
    last_failed: Option<SystemTime>,
}

enum WatchOutcome {
    Unchanged,
    Reload(ClientConfig),
    Invalid(String),
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn poll_config(path: &Path, state: &mut WatchState) -> WatchOutcome {
    let cur = mtime(path);
    if cur == state.last_ok || cur == state.last_failed {
        return WatchOutcome::Unchanged;
    }
    let loaded =
        jumar_common::startup::load_config::<ClientConfig>(path.to_str().unwrap_or_default())
            .and_then(|cfg| {
                jumar_common::config::validate_client_config(&cfg)?;
                Ok(cfg)
            });
    match loaded {
        Ok(cfg) => {
            state.last_ok = cur;
            state.last_failed = None;
            WatchOutcome::Reload(cfg)
        }
        Err(e) => {
            state.last_failed = cur;
            WatchOutcome::Invalid(e)
        }
    }
}

/// #111: compare the CA file's current content against the baseline.
/// Returns true (and updates the baseline) when the content changed —
/// including the file becoming unreadable/deleted, which is a
/// revocation and must tear the connection down. Content comparison
/// (not mtime) also catches timestamp-preserving replaces.
fn check_ca_content(current: &ClientConfig, baseline: &mut Option<Vec<u8>>) -> bool {
    let Some(path) = current.ca_cert.as_deref() else {
        return false;
    };
    let now = std::fs::read(path).ok();
    if now != *baseline {
        *baseline = now;
        true
    } else {
        false
    }
}

/// Spawn the config watcher. Valid new configs are sent on `tx`; invalid
/// ones are logged and the previous config keeps running (a bad edit must
/// never kill working tunnels — startup remains fail-fast). The CA file
/// of the current config is watched too (#111): a content change at the
/// same path is pushed as an identity change.
pub fn spawn_config_watcher(
    path: PathBuf,
    initial: ClientConfig,
    tx: tokio::sync::watch::Sender<ReloadNotice>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut state = WatchState {
            last_ok: mtime(&path),
            last_failed: None,
        };
        let mut current = initial;
        let mut ca_baseline: Option<Vec<u8>> = current
            .ca_cert
            .as_deref()
            .and_then(|p| std::fs::read(p).ok());
        loop {
            tokio::time::sleep(CONFIG_POLL_INTERVAL).await;
            match poll_config(&path, &mut state) {
                WatchOutcome::Unchanged => {}
                WatchOutcome::Reload(cfg) => {
                    info!("config file changed, reloading (#6)");
                    ca_baseline = cfg.ca_cert.as_deref().and_then(|p| std::fs::read(p).ok());
                    current = cfg.clone();
                    // Sending fails only if the main loop is gone.
                    let _ = tx.send(ReloadNotice {
                        config: cfg,
                        ca_content_changed: false,
                    });
                }
                WatchOutcome::Invalid(e) => {
                    warn!("config reload failed, keeping previous config: {e}")
                }
            }
            // #111: CA content check. After a config reload the baseline
            // was just retaken, so this is a no-op then.
            if check_ca_content(&current, &mut ca_baseline) {
                info!("CA file content changed at the same path — identity change (#111)");
                let _ = tx.send(ReloadNotice {
                    config: current.clone(),
                    ca_content_changed: true,
                });
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
server_addr = "jumar.example.com"
client_id = "stack-a"
token = "0123456789abcdef0123456789abcdef"

[[routes]]
edge = "app.example.com"
backend = "127.0.0.1:3000"
"#;

    fn temp_file(name: &str, content: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("jumar-reload-{name}-{}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn valid_change_reloads() {
        let path = temp_file("valid", VALID);
        let mut state = WatchState {
            last_ok: mtime(&path),
            last_failed: None,
        };
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Unchanged
        ));
        // A changed file with a valid config reloads.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state) {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            _ => panic!("expected Reload"),
        }
        // No further change: no repeat.
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Unchanged
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn invalid_change_keeps_old_and_is_not_repeated() {
        let path = temp_file("invalid", VALID);
        let mut state = WatchState {
            last_ok: mtime(&path),
            last_failed: None,
        };
        // A broken edit: logged once, previous config keeps running.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, "this is not toml [[[").unwrap();
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Invalid(_)
        ));
        // Same broken file: not logged again every poll.
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Unchanged
        ));
        // The writer finishes with a valid file (new mtime): retried and
        // accepted — a multi-step save must not stick.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, VALID).unwrap();
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Reload(_)
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn semantically_invalid_config_is_rejected() {
        // Parses as TOML but fails validation (empty token).
        let path = temp_file(
            "seminvalid",
            &VALID.replace("0123456789abcdef0123456789abcdef", ""),
        );
        let mut state = WatchState {
            last_ok: None,
            last_failed: None,
        };
        assert!(matches!(
            poll_config(&path, &mut state),
            WatchOutcome::Invalid(_)
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ca_content_change_at_same_path_is_detected() {
        // #111: replacing the CA file at the same path (revocation
        // response) must be detected by CONTENT, not path or mtime.
        let ca = temp_file("ca", "CA-CONTENT-V1");
        let cfg_path = temp_file("ca-cfg", VALID);
        let mut cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        cfg.ca_cert = Some(ca.to_string_lossy().into_owned());
        let mut baseline = std::fs::read(&ca).ok();
        // Unchanged content → no change.
        assert!(!check_ca_content(&cfg, &mut baseline));
        // Same-path replace with new content (mtime preserved or not —
        // content comparison catches both) → detected.
        std::fs::write(&ca, "CA-CONTENT-V2").unwrap();
        assert!(check_ca_content(&cfg, &mut baseline));
        // Baseline updated: no repeat.
        assert!(!check_ca_content(&cfg, &mut baseline));
        // Deletion (trust removed) is also a change.
        std::fs::remove_file(&ca).unwrap();
        assert!(check_ca_content(&cfg, &mut baseline));
        // No CA configured → never a change.
        let mut no_ca: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        no_ca.ca_cert = None;
        let mut empty: Option<Vec<u8>> = None;
        assert!(!check_ca_content(&no_ca, &mut empty));
        let _ = std::fs::remove_file(&cfg_path);
    }
}
