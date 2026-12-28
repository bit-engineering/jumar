//! Live config reload (#6): watch the config file and push validated new
//! configs to the main loop. Routes-only changes are pushed as a
//! RouteSnapshot on the live control stream (#91); identity changes
//! (server/token/label/CA) tear the connection down first and redial —
//! there is no soft-drain in v4.

use jumar_common::logging::{info, warn};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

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
    /// #156: generation of the CA change this notice carries (0 when
    /// `ca_content_changed` is false). Main echoes it in the ack so a
    /// STALE ack cannot clear a newer unconsumed change.
    pub ca_generation: u64,
}

/// How often the config file is checked for changes (#6). Operator-driven
/// changes are rare; a few seconds of pickup delay is fine.
const CONFIG_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Content state of the watcher (#119): the config file is compared by
/// CONTENT, not mtime — a deployment tool that preserves timestamps can
/// replace the config without any mtime event, and correcting an invalid
/// file while preserving the failed mtime would leave the failure
/// latched. A failed load does NOT advance `last_ok`: a writer may save
/// in several steps, and the intermediate partial file must not stick —
/// the completed file (new content) is retried. Failed content is
/// remembered in `last_failed` so a genuinely invalid config is logged
/// once, not every poll.
///
/// #173: `read_error_latched` tracks READ failures distinctly from
/// "no previously failed byte string" — after every success
/// `last_failed` is None, and a read failure also yields None, so
/// comparing the two would silently classify an unreadable/deleted
/// config as "unchanged" forever. The first read error is reported once
/// (latched so a persistent failure is not logged every poll) without
/// advancing `last_ok`, so a readable file with new content is still
/// applied when it reappears.
#[derive(Default)]
struct WatchState {
    last_ok: Option<Vec<u8>>,
    last_failed: Option<Vec<u8>>,
    read_error_latched: bool,
}

#[derive(Debug)]
enum WatchOutcome {
    Unchanged,
    Reload(ClientConfig),
    Invalid(String),
}

/// #193/#205/#206: read the config file with a bounded wait, a
/// race-free non-regular-file rejection and a byte cap — the whole
/// operation (open + fstat + capped read) runs inside one deadline, and
/// the type check is an fstat on the opened descriptor after a
/// nonblocking open, so a FIFO swapped in at the config path can
/// neither block the open nor pass the check (see
/// `jumar_common::fsutil`). Over-cap reads fail like any other read
/// failure (fail-closed, #173).
async fn read_config_bytes(path: &Path) -> Option<Vec<u8>> {
    jumar_common::fsutil::read_file_capped_async(
        &path.to_string_lossy(),
        jumar_common::fsutil::MAX_CONFIG_BYTES,
    )
    .await
    .ok()
}

async fn poll_config(path: &Path, state: &mut WatchState) -> WatchOutcome {
    // #193/#205/#206: bounded, capped async read — a stalled filesystem
    // must not park the watcher task, non-regular files are rejected via
    // fstat on the opened descriptor, and over-cap files fail closed.
    let content = read_config_bytes(path).await;
    if content.is_none() {
        // #173: a read failure is NOT "unchanged" — report the first one
        // (latched; a persistent failure is not logged every poll) and
        // keep last_ok untouched so a reappearing file is still compared
        // against the last good content.
        if state.read_error_latched {
            return WatchOutcome::Unchanged;
        }
        state.read_error_latched = true;
        return WatchOutcome::Invalid(format!("cannot read config {}", path.display()));
    }
    state.read_error_latched = false;
    if content == state.last_ok || content == state.last_failed {
        return WatchOutcome::Unchanged;
    }
    // #140: parse the very bytes that were compared — re-reading the path
    // here could see different bytes than the comparison saw (write race),
    // latching content as last_ok/last_failed that was never actually
    // parsed, so the settled file could stay unapplied indefinitely.
    let loaded = match &content {
        Some(bytes) => String::from_utf8(bytes.clone())
            .map_err(|e| format!("config is not UTF-8: {e}"))
            .and_then(|raw| {
                jumar_common::startup::load_config_str::<ClientConfig>(
                    &raw,
                    &path.to_string_lossy(),
                )
            }),
        None => Err(format!("cannot read config {}", path.display())),
    }
    .and_then(|cfg| {
        jumar_common::config::validate_client_config(&cfg)?;
        Ok(cfg)
    });
    match loaded {
        Ok(cfg) => {
            state.last_ok = content;
            state.last_failed = None;
            WatchOutcome::Reload(cfg)
        }
        Err(e) => {
            state.last_failed = content;
            WatchOutcome::Invalid(e)
        }
    }
}

/// #111: compare the CA file's current content against the baseline.
/// Returns true (and updates the baseline) when the content changed —
/// including the file becoming unreadable/deleted, which is a
/// revocation and must tear the connection down. Content comparison
/// (not mtime) also catches timestamp-preserving replaces.
///
/// #193: the read is the bounded async variant — a blocked read must
/// not stop subsequent revocation polls.
async fn check_ca_content(current: &ClientConfig, baseline: &mut Option<Vec<u8>>) -> bool {
    let Some(path) = current.ca_cert.as_deref() else {
        return false;
    };
    // #171: capped read (mirrors the server's #161) — a huge/sparse file
    // at the CA path must not be read whole on every poll; over-cap reads
    // as unreadable, i.e. a content change → teardown (fail-closed).
    let now =
        jumar_common::fsutil::read_file_capped_async(path, jumar_common::fsutil::MAX_PEM_BYTES)
            .await
            .ok();
    if now != *baseline {
        *baseline = now;
        true
    } else {
        false
    }
}

/// #132/#156: sticky CA-change state. A detected content change bumps
/// the generation and parks it as pending until main acks THAT
/// generation — a stale ack for an older generation cannot clear a
/// newer unconsumed change (#156), and an unconsumed `true` cannot be
/// overwritten by a later `false` notice on the watch channel (#132).
#[derive(Default)]
struct CaChangeState {
    generation: u64,
    pending: Option<u64>,
}

impl CaChangeState {
    /// Record a newly detected CA content change; returns the generation
    /// the notice carries.
    fn notice(&mut self) -> u64 {
        // #207: saturating, never wrapping — generation 0 is the
        // "no CA change" sentinel in notices (carry() returns 0 when
        // nothing is pending, and the watcher loop ignores ack 0), so a
        // wrap at u64::MAX would mint generation 0 and break the ack
        // protocol. At the (unreachable, ~2^64 changes) saturation
        // point each new change re-parks u64::MAX and ack(u64::MAX)
        // still clears it — the protocol keeps working.
        self.generation = self.generation.saturating_add(1);
        self.pending = Some(self.generation);
        self.generation
    }

    /// The generation an outgoing notice carries: the pending one if
    /// any (sticky, #132), else 0.
    fn carry(&self) -> u64 {
        self.pending.unwrap_or(0)
    }

    fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Main consumed a notice carrying `gen`: clear only when it matches
    /// the currently pending generation (#156).
    fn ack(&mut self, gen: u64) {
        if self.pending == Some(gen) {
            self.pending = None;
        }
    }
}

/// #132: one watcher Reload iteration, extracted for tests. Computes the
/// CA content change BEFORE retaking the baseline (the old code retook
/// first and reported `false`, losing a revocation that landed in the
/// same poll as a config edit) and ORs the result into the sticky pending
/// state so a later `false` notice cannot overwrite an unconsumed `true`.
///
/// #207: re-samples the ack immediately before emitting — main may have
/// consumed and acked the pending generation while this poll was in
/// flight (the loop-top sample already passed), and re-emitting an
/// already-acked generation would cause a duplicate identity teardown.
/// This narrows the race window to the send itself; the main-side
/// generation dedupe is the backstop for that remainder.
async fn handle_reload(
    cfg: ClientConfig,
    current: &mut ClientConfig,
    ca_baseline: &mut Option<Vec<u8>>,
    ca: &mut CaChangeState,
    acked: &AtomicU64,
) -> ReloadNotice {
    let ca_changed = check_ca_content(&cfg, ca_baseline).await;
    if ca_changed {
        ca.notice();
    }
    let gen = acked.load(Ordering::Relaxed);
    if gen != 0 {
        ca.ack(gen);
    }
    *current = cfg.clone();
    ReloadNotice {
        config: cfg,
        ca_content_changed: ca.is_pending(),
        ca_generation: ca.carry(),
    }
}

/// Spawn the config watcher. Valid new configs are sent on `tx`; invalid
/// ones are logged and the previous config keeps running (a bad edit must
/// never kill working tunnels — startup remains fail-fast). The CA file
/// of the current config is watched too (#111): a content change at the
/// same path is pushed as an identity change.
///
/// #132: `ca_content_changed` is STICKY in the watcher until main
/// acknowledges consumption via `acked`. The watch channel keeps only
/// the latest value, so without stickiness a `true` notice could be
/// overwritten by a later `false` notice before main polls — losing a
/// revocation. Main acks whenever it consumes a notice carrying `true`.
///
/// #195: `acked` is an AtomicU64 holding the LATEST acked generation
/// (main uses fetch_max), not a queue — only the latest ack is
/// meaningful (ack(gen) clears only an exactly-matching pending
/// generation), so no acknowledgement can be dropped. The previous
/// capacity-1 try_send channel could lose an ack when two notices
/// landed between watcher drains, leaving the pending generation set
/// and causing spurious identity reconnects on later reloads.
///
/// #152: `initial_config_bytes` / `initial_ca_bytes` are the exact bytes
/// main loaded at startup (it parses the very bytes it read, #140
/// pattern). They seed `last_ok` / `ca_baseline` so a write racing the
/// watcher startup is detected as a change instead of being latched as
/// already-applied.
pub fn spawn_config_watcher(
    path: PathBuf,
    initial: ClientConfig,
    initial_config_bytes: Vec<u8>,
    initial_ca_bytes: Option<Vec<u8>>,
    tx: tokio::sync::watch::Sender<ReloadNotice>,
    acked: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut state = WatchState {
            last_ok: Some(initial_config_bytes),
            last_failed: None,
            read_error_latched: false,
        };
        let mut current = initial;
        let mut ca_baseline: Option<Vec<u8>> = initial_ca_bytes;
        let mut ca = CaChangeState::default();
        loop {
            // #132/#156/#195: main consumed a CA-change notice — clear
            // the sticky state only when the acked generation matches
            // the currently pending one (a stale ack must not clear a
            // newer unconsumed change). Reading the latest acked
            // generation is idempotent and cannot miss an ack.
            let gen = acked.load(Ordering::Relaxed);
            if gen != 0 {
                ca.ack(gen);
            }
            tokio::time::sleep(CONFIG_POLL_INTERVAL).await;
            match poll_config(&path, &mut state).await {
                WatchOutcome::Unchanged => {}
                WatchOutcome::Reload(cfg) => {
                    info!("config file changed, reloading (#6)");
                    // #132: see handle_reload — the CA change is computed
                    // before the baseline is retaken, and the sticky state
                    // protects an unconsumed `true` from being overwritten.
                    // #207: handle_reload re-samples the ack just before
                    // emitting so an already-acked generation is not
                    // re-emitted.
                    let notice =
                        handle_reload(cfg, &mut current, &mut ca_baseline, &mut ca, &acked).await;
                    // Sending fails only if the main loop is gone.
                    let _ = tx.send(notice);
                }
                WatchOutcome::Invalid(e) => {
                    warn!("config reload failed, keeping previous config: {e}")
                }
            }
            // #111: CA content check. After a config reload the baseline
            // was just retaken, so this is a no-op then.
            if check_ca_content(&current, &mut ca_baseline).await {
                info!("CA file content changed at the same path — identity change (#111)");
                let gen = ca.notice();
                let _ = tx.send(ReloadNotice {
                    config: current.clone(),
                    ca_content_changed: true,
                    ca_generation: gen,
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

    #[tokio::test]
    async fn watcher_seeded_with_main_bytes_detects_racing_write() {
        // #152: main loaded A; the file was replaced with B before the
        // watcher started. Seeded with main's bytes (A), the first poll
        // must report a Reload — previously the watcher re-read the file
        // itself, latched B as last_ok, and B was never applied.
        let path = temp_file("race", VALID);
        let main_bytes = std::fs::read(&path).unwrap();
        // The racing write, before the watcher's first poll:
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        let mut state = WatchState {
            last_ok: Some(main_bytes),
            last_failed: None,
            read_error_latched: false,
        };
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected Reload, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn valid_change_reloads() {
        let path = temp_file("valid", VALID);
        let mut state = WatchState {
            last_ok: std::fs::read(&path).ok(),
            last_failed: None,
            read_error_latched: false,
        };
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        // A changed file with a valid config reloads — detected by
        // content, no mtime separation needed (#119).
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            _ => panic!("expected Reload"),
        }
        // No further change: no repeat.
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn identical_content_rewrite_is_not_a_reload() {
        // #119: comparison is by CONTENT — rewriting the same bytes (new
        // mtime) must NOT trigger a reload. This is the inverse of the
        // timestamp-preserving-replace scenario and proves the comparison
        // is content-based.
        let path = temp_file("same", VALID);
        let mut state = WatchState {
            last_ok: std::fs::read(&path).ok(),
            last_failed: None,
            read_error_latched: false,
        };
        std::fs::write(&path, VALID).unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn invalid_change_keeps_old_and_is_not_repeated() {
        let path = temp_file("invalid", VALID);
        let mut state = WatchState {
            last_ok: std::fs::read(&path).ok(),
            last_failed: None,
            read_error_latched: false,
        };
        // A broken edit: logged once, previous config keeps running.
        std::fs::write(&path, "this is not toml [[[").unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Invalid(_)
        ));
        // Same broken content: not logged again every poll.
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        // The writer finishes with a DIFFERENT valid file (new content):
        // retried and accepted — a multi-step save must not stick.
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected Reload, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn restore_of_running_content_after_failure_is_not_a_reload() {
        // #119 semantics: after a failed edit, restoring the content that
        // is ALREADY running (last_ok) needs no reload — the file matches
        // the live config again.
        let path = temp_file("restore", VALID);
        let mut state = WatchState {
            last_ok: std::fs::read(&path).ok(),
            last_failed: None,
            read_error_latched: false,
        };
        std::fs::write(&path, "broken [[[").unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Invalid(_)
        ));
        std::fs::write(&path, VALID).unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn semantically_invalid_config_is_rejected() {
        // Parses as TOML but fails validation (empty token).
        let path = temp_file(
            "seminvalid",
            &VALID.replace("0123456789abcdef0123456789abcdef", ""),
        );
        let mut state = WatchState {
            last_ok: None,
            last_failed: None,
            read_error_latched: false,
        };
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Invalid(_)
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn semaphore_overflow_reload_preserves_previous_and_recovers() {
        let path = temp_file("semaphore185", VALID);
        let previous = std::fs::read(&path).unwrap();
        let mut state = WatchState {
            last_ok: Some(previous),
            last_failed: None,
            read_error_latched: false,
        };
        let overflow = (tokio::sync::Semaphore::MAX_PERMITS / 4 + 1).to_string();
        let invalid = VALID.replace(
            "[[routes]]",
            &format!("expected_visitors_per_client = {overflow}\n\n[[routes]]"),
        );
        std::fs::write(&path, invalid).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Invalid(error) => {
                assert!(error.contains("expected_visitors_per_client"), "{error}");
                assert!(error.contains("Tokio semaphore maximum"), "{error}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        assert!(state.last_ok.is_some(), "previous good bytes must be kept");

        // A later valid edit is not blocked by the rejected content.
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected recovered Reload, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn ca_revocation_in_same_poll_as_reload_is_not_lost() {
        // #132 regression: the Reload branch must compute the CA content
        // change BEFORE retaking the baseline. The old code retook the
        // baseline from the new file first and reported `false`, so a
        // revocation landing in the same poll as any config edit was lost
        // and the old connection kept trusting the removed CA.
        let ca = temp_file("ca132", "CA-V1");
        let cfg_path = temp_file("cfg132", VALID);
        let mut cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        cfg.ca_cert = Some(ca.to_string_lossy().into_owned());
        let mut current = cfg.clone();
        let mut baseline = std::fs::read(&ca).ok();
        let mut ca_state = CaChangeState::default();

        // Operator revokes the CA and edits the config within one poll.
        std::fs::write(&ca, "CA-V2").unwrap();
        let notice = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(
            notice.ca_content_changed,
            "same-poll revocation must surface as an identity change"
        );
        assert!(ca_state.is_pending());
        assert_eq!(notice.ca_generation, 1);

        // Sticky until main acks: a later routes-only reload still carries
        // `true` — an unconsumed true notice cannot be overwritten by a
        // later false one on the watch channel.
        let notice2 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(notice2.ca_content_changed);
        assert_eq!(notice2.ca_generation, 1);

        // After main acknowledges consumption, the flag clears and later
        // reloads are plain routes-only notices again.
        ca_state.ack(notice.ca_generation);
        let notice3 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(!notice3.ca_content_changed);
        assert_eq!(notice3.ca_generation, 0);

        let _ = std::fs::remove_file(&ca);
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[tokio::test]
    async fn stale_ack_does_not_clear_a_newer_pending_change() {
        // #156 regression: an ack for generation 1 arriving AFTER
        // generation 2 was emitted (but not yet consumed by main) must
        // not clear the pending state — otherwise a later config-only
        // reload overwrites the unconsumed `true` notice on the watch
        // channel and the revocation is lost.
        let ca = temp_file("ca156", "CA-V1");
        let cfg_path = temp_file("cfg156", VALID);
        let mut cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        cfg.ca_cert = Some(ca.to_string_lossy().into_owned());
        let mut current = cfg.clone();
        let mut baseline = std::fs::read(&ca).ok();
        let mut ca_state = CaChangeState::default();

        // Change 1: emitted and consumed (acked).
        std::fs::write(&ca, "CA-V2").unwrap();
        let n1 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(n1.ca_content_changed);
        assert_eq!(n1.ca_generation, 1);
        ca_state.ack(n1.ca_generation);
        assert!(!ca_state.is_pending());

        // Change 2: emitted, NOT yet consumed by main.
        std::fs::write(&ca, "CA-V3").unwrap();
        let n2 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(n2.ca_content_changed);
        assert_eq!(n2.ca_generation, 2);

        // The STALE ack for generation 1 arrives now — must not clear
        // the pending generation 2.
        ca_state.ack(1);
        assert!(
            ca_state.is_pending(),
            "stale ack cleared a newer pending change (#156)"
        );

        // A later config-only reload still carries the pending change…
        let n3 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(n3.ca_content_changed);
        assert_eq!(n3.ca_generation, 2);

        // …until main acks generation 2 itself.
        ca_state.ack(2);
        assert!(!ca_state.is_pending());
        let n4 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &AtomicU64::new(0),
        )
        .await;
        assert!(!n4.ca_content_changed);

        let _ = std::fs::remove_file(&ca);
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[tokio::test]
    async fn ca_content_change_at_same_path_is_detected() {
        // #111: replacing the CA file at the same path (revocation
        // response) must be detected by CONTENT, not path or mtime.
        let ca = temp_file("ca", "CA-CONTENT-V1");
        let cfg_path = temp_file("ca-cfg", VALID);
        let mut cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        cfg.ca_cert = Some(ca.to_string_lossy().into_owned());
        let mut baseline = std::fs::read(&ca).ok();
        // Unchanged content → no change.
        assert!(!check_ca_content(&cfg, &mut baseline).await);
        // Same-path replace with new content (mtime preserved or not —
        // content comparison catches both) → detected.
        std::fs::write(&ca, "CA-CONTENT-V2").unwrap();
        assert!(check_ca_content(&cfg, &mut baseline).await);
        // Baseline updated: no repeat.
        assert!(!check_ca_content(&cfg, &mut baseline).await);
        // Deletion (trust removed) is also a change.
        std::fs::remove_file(&ca).unwrap();
        assert!(check_ca_content(&cfg, &mut baseline).await);
        // No CA configured → never a change.
        let mut no_ca: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        no_ca.ca_cert = None;
        let mut empty: Option<Vec<u8>> = None;
        assert!(!check_ca_content(&no_ca, &mut empty).await);
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[tokio::test]
    async fn latest_ack_clears_pending_when_two_notices_land_before_drain() {
        // #195 regression: two CA-change notices (generations 1 and 2)
        // are consumed by main before the watcher polls again. The old
        // capacity-1 try_send ack queue DROPPED the second ack, leaving
        // generation 2 pending forever — every later reload then carried
        // ca_content_changed=true and caused spurious identity
        // reconnects. With the AtomicU64 fetch_max ack the watcher sees
        // the latest generation and clears exactly it.
        let acked = Arc::new(AtomicU64::new(0));
        let mut ca = CaChangeState::default();

        // Notice 1 emitted (pending = 1) and consumed by main.
        let g1 = ca.notice();
        assert_eq!(g1, 1);
        acked.fetch_max(g1, Ordering::Relaxed);
        // Notice 2 emitted before the watcher drains (pending = 2) and
        // consumed by main — the old queue would have dropped this ack.
        let g2 = ca.notice();
        assert_eq!(g2, 2);
        acked.fetch_max(g2, Ordering::Relaxed);

        // Watcher poll start: read the latest acked generation.
        let gen = acked.load(Ordering::Relaxed);
        assert_eq!(gen, 2, "fetch_max keeps the latest ack");
        ca.ack(gen);
        assert!(
            !ca.is_pending(),
            "the latest ack must clear the pending generation (#195)"
        );

        // A stale ack can never clear a NEWER pending change (#156
        // still holds with the atomic ack).
        let g3 = ca.notice();
        acked.fetch_max(g2, Ordering::Relaxed); // stale ack for gen 2
        let gen = acked.load(Ordering::Relaxed);
        ca.ack(gen);
        assert!(ca.is_pending(), "stale ack cleared a newer pending change");
        acked.fetch_max(g3, Ordering::Relaxed);
        let gen = acked.load(Ordering::Relaxed);
        ca.ack(gen);
        assert!(!ca.is_pending());
    }

    #[tokio::test]
    async fn unreadable_config_is_reported_once_not_silently_unchanged() {
        // #173: after a successful load, an unreadable/deleted config
        // must surface as Invalid (warned) — previously content None ==
        // last_failed None classified it as Unchanged forever, so an
        // operator revoking the config saw no reaction at all.
        let path = temp_file("unreadable", VALID);
        let mut state = WatchState {
            last_ok: std::fs::read(&path).ok(),
            last_failed: None,
            read_error_latched: false,
        };
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        // The file becomes unreadable (deleted): the first poll reports
        // the read failure...
        std::fs::remove_file(&path).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Invalid(e) => assert!(e.contains("cannot read config")),
            other => panic!("expected Invalid, got {other:?}"),
        }
        // ...and a persistent failure is not re-logged every poll.
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        // The file reappears with the SAME content: no reload, and the
        // latch resets so a future failure is reported again.
        std::fs::write(&path, VALID).unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Invalid(_)
        ));
        // Reappearing with NEW content still reloads (last_ok untouched
        // by the read failure).
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected Reload, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn over_cap_config_fails_closed_like_a_read_error() {
        // #206: a config above MAX_CONFIG_BYTES is unreadable — the
        // watcher reports Invalid (latched, like #173 read failures)
        // and keeps last_ok untouched, so a later valid file still
        // reloads.
        let path = temp_file("overcap", VALID);
        let big = vec![b'x'; jumar_common::fsutil::MAX_CONFIG_BYTES as usize + 1];
        std::fs::write(&path, &big).unwrap();
        let mut state = WatchState {
            last_ok: Some(VALID.as_bytes().to_vec()),
            last_failed: None,
            read_error_latched: false,
        };
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Invalid(_)
        ));
        assert!(state.read_error_latched);
        assert_eq!(state.last_ok.as_deref(), Some(VALID.as_bytes()));
        // A persistent over-cap file is not re-reported every poll.
        assert!(matches!(
            poll_config(&path, &mut state).await,
            WatchOutcome::Unchanged
        ));
        // A valid file afterwards still reloads.
        std::fs::write(&path, VALID.replace("stack-a", "stack-b")).unwrap();
        match poll_config(&path, &mut state).await {
            WatchOutcome::Reload(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected Reload, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn acked_generation_is_not_reemitted_by_a_later_reload() {
        // #207 regression: the watcher sampled the ack at the TOP of its
        // loop; main consumed and acked generation 1 during the 5 s sleep,
        // and the next config reload re-emitted the ALREADY-ACKED
        // generation — a duplicate identity teardown. handle_reload now
        // re-samples the ack immediately before emitting.
        let ca = temp_file("ca207", "CA-V1");
        let cfg_path = temp_file("cfg207", VALID);
        let mut cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        cfg.ca_cert = Some(ca.to_string_lossy().into_owned());
        let mut current = cfg.clone();
        let mut baseline = std::fs::read(&ca).ok();
        let mut ca_state = CaChangeState::default();
        let acked = AtomicU64::new(0);

        // CA change detected: generation 1 is pending and emitted.
        std::fs::write(&ca, "CA-V2").unwrap();
        let notice = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &acked,
        )
        .await;
        assert!(notice.ca_content_changed);
        assert_eq!(notice.ca_generation, 1);

        // Main consumed the notice and acked generation 1 — but the
        // watcher's loop-top sample already passed (the interleaving of
        // #207). The ack lives only in the atomic.
        acked.store(1, Ordering::Relaxed);

        // A config reload in the next poll must NOT re-emit generation 1.
        let notice2 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &acked,
        )
        .await;
        assert!(
            !notice2.ca_content_changed,
            "an already-acked generation must not be re-emitted (#207)"
        );
        assert_eq!(notice2.ca_generation, 0);
        assert!(!ca_state.is_pending());

        // A NEWER change still surfaces: the ack of generation 1 must not
        // clear a generation-2 pending state (#156 protection retained).
        std::fs::write(&ca, "CA-V3").unwrap();
        let notice3 = handle_reload(
            cfg.clone(),
            &mut current,
            &mut baseline,
            &mut ca_state,
            &acked,
        )
        .await;
        assert!(notice3.ca_content_changed);
        assert_eq!(notice3.ca_generation, 2);

        let _ = std::fs::remove_file(&ca);
        let _ = std::fs::remove_file(&cfg_path);
    }
}
