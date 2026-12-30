//! Live config reload (#6): watch the config file and push validated new
//! configs to the main loop. Routes-only changes are pushed as a
//! RouteSnapshot on the live control stream (PROTOCOL.md §4.2); identity changes
//! (server/token/label/CA) tear the connection down first and redial —
//! there is no soft-drain in v4.

use jumar_common::config::ConfigError;
use jumar_common::logging::{info, warn};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::ClientConfig;

/// One event the watcher pushes on the reload queue (#245). Both
/// variants carry the watcher's current config at send time; main
/// drains the queue and folds a batch into one ReloadNotice (see
/// `fold_reload_events` in main.rs).
#[derive(Clone, Debug)]
pub enum ReloadEvent {
    /// The config file changed and validated (#6).
    Config(ClientConfig),
    /// #111: the CA file's CONTENT changed at the same path — an
    /// identity change even though the config itself may be unchanged
    /// (revocation response: an operator replacing ca.pem to remove
    /// trust in a CA must tear the connection down).
    CaChanged(ClientConfig),
}

/// What main classifies after drain-and-fold coalescing (#245): the
/// folded currency of a drained event batch — the LAST event's config
/// and the OR of all CA-change flags.
#[derive(Clone, Debug)]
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
    Invalid(ConfigError),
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
        return WatchOutcome::Invalid(ConfigError::Read(format!(
            "cannot read config {}",
            path.display()
        )));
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
            .map_err(|e| ConfigError::Read(format!("config is not UTF-8: {e}")))
            .and_then(|raw| {
                jumar_common::startup::load_config_str::<ClientConfig>(
                    &raw,
                    &path.to_string_lossy(),
                )
            }),
        None => Err(ConfigError::Read(format!(
            "cannot read config {}",
            path.display()
        ))),
    }
    .and_then(|cfg| {
        crate::config::validate_client_config(&cfg)?;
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

/// #245: one watcher poll iteration, extracted for tests. On a valid
/// config change the CA content change is computed BEFORE `current` and
/// the CA baseline are updated (#132: a revocation landing in the same
/// poll as a config edit must not be lost), then a Config event is
/// sent, then — only when the CA content actually changed — a CaChanged
/// event. `check_ca_content` updates the baseline as a side effect, so
/// each real content change yields exactly ONE CaChanged event: the
/// loop-top check at the bottom re-checks the already-updated baseline
/// and stays silent for the same change.
async fn watcher_poll(
    path: &Path,
    state: &mut WatchState,
    current: &mut ClientConfig,
    ca_baseline: &mut Option<Vec<u8>>,
    tx: &tokio::sync::mpsc::Sender<ReloadEvent>,
) {
    match poll_config(path, state).await {
        WatchOutcome::Unchanged => {}
        WatchOutcome::Reload(cfg) => {
            info!("config file changed, reloading (#6)");
            // #132: compute the CA change against the new config BEFORE
            // assigning `current` — the baseline update inside
            // check_ca_content is what makes the loop-top check below a
            // no-op for this same change (exactly one event, #245).
            let ca_changed = check_ca_content(&cfg, ca_baseline).await;
            *current = cfg;
            // Sending fails only if the main loop is gone. The send
            // awaits capacity on the bounded queue — backpressure is
            // intended (#245): the watcher must never drop a change.
            let _ = tx.send(ReloadEvent::Config(current.clone())).await;
            if ca_changed {
                let _ = tx.send(ReloadEvent::CaChanged(current.clone())).await;
            }
        }
        WatchOutcome::Invalid(e) => {
            warn!("config reload failed, keeping previous config: {e}")
        }
    }
    // #111: CA content check. After a config reload the baseline was
    // just retaken, so this is a no-op then.
    if check_ca_content(current, ca_baseline).await {
        info!("CA file content changed at the same path — identity change (#111)");
        let _ = tx.send(ReloadEvent::CaChanged(current.clone())).await;
    }
}

/// Spawn the config watcher. Valid new configs are sent on `tx`; invalid
/// ones are logged and the previous config keeps running (a bad edit must
/// never kill working tunnels — startup remains fail-fast). The CA file
/// of the current config is watched too (#111): a content change at the
/// same path is pushed as an identity change.
///
/// #245: events go on a BOUNDED mpsc queue (capacity chosen by the
/// caller), not a watch channel. The queue itself is the coordination
/// state: an unconsumed CaChanged event sits in the queue until main
/// drains it, so no sticky pending flag, generation counter or ack
/// channel is needed — a later event can never overwrite an unconsumed
/// one (the #132 failure mode of latest-value channels), and main's
/// drain-and-fold coalesces a batch into one notice so a save storm
/// causes one teardown, not one per event. Sends await capacity
/// (backpressure is intended): the watcher never drops a change, it
/// just polls slower when main is backed up.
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
    tx: tokio::sync::mpsc::Sender<ReloadEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut state = WatchState {
            last_ok: Some(initial_config_bytes),
            last_failed: None,
            read_error_latched: false,
        };
        let mut current = initial;
        let mut ca_baseline: Option<Vec<u8>> = initial_ca_bytes;
        loop {
            tokio::time::sleep(CONFIG_POLL_INTERVAL).await;
            watcher_poll(&path, &mut state, &mut current, &mut ca_baseline, &tx).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::error::TryRecvError;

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

    /// Config text that points at the given CA file. `ca_cert` is a
    /// top-level key, so it must be placed before the [[routes]] table.
    fn with_ca(cfg_text: &str, ca: &Path) -> String {
        cfg_text.replace(
            "[[routes]]",
            &format!("ca_cert = \"{}\"\n\n[[routes]]", ca.display()),
        )
    }

    /// A watcher fixture: config file + CA file, seeded the way main
    /// seeds the watcher at startup (#152). The config FILE carries the
    /// ca_cert key — a reloaded config is parsed from the file, so the
    /// CA path must survive a reload.
    struct Fixture {
        ca: PathBuf,
        cfg_path: PathBuf,
        state: WatchState,
        current: ClientConfig,
        baseline: Option<Vec<u8>>,
        tx: tokio::sync::mpsc::Sender<ReloadEvent>,
        rx: tokio::sync::mpsc::Receiver<ReloadEvent>,
    }

    fn fixture(name: &str) -> Fixture {
        let ca = temp_file(&format!("{name}-ca"), "CA-V1");
        let cfg_path = temp_file(&format!("{name}-cfg"), &with_ca(VALID, &ca));
        let cfg: ClientConfig =
            jumar_common::startup::load_config(cfg_path.to_str().unwrap()).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        Fixture {
            baseline: std::fs::read(&ca).ok(),
            state: WatchState {
                last_ok: std::fs::read(&cfg_path).ok(),
                last_failed: None,
                read_error_latched: false,
            },
            current: cfg,
            ca,
            cfg_path,
            tx,
            rx,
        }
    }

    impl Fixture {
        async fn poll(&mut self) {
            watcher_poll(
                &self.cfg_path,
                &mut self.state,
                &mut self.current,
                &mut self.baseline,
                &self.tx,
            )
            .await;
        }

        fn next_event(&mut self) -> ReloadEvent {
            self.rx.try_recv().expect("expected a queued reload event")
        }

        fn assert_queue_empty(&mut self) {
            match self.rx.try_recv() {
                Err(TryRecvError::Empty) => {}
                other => panic!("expected an empty queue, got {other:?}"),
            }
        }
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
                // #249: the failure class is matchable, the text unchanged.
                assert!(matches!(error, ConfigError::Validation(_)));
                let error = error.to_string();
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
        // #132 regression (#245 mpsc edition): the Reload branch must
        // compute the CA content change BEFORE updating `current` and the
        // baseline. The old code retook the baseline from the new file
        // first and reported `false`, so a revocation landing in the same
        // poll as any config edit was lost and the old connection kept
        // trusting the removed CA. Now BOTH events must arrive — the
        // Config event AND the CaChanged event — and main's fold merges
        // them into one identity-change notice.
        let mut f = fixture("cfg132");
        // Operator revokes the CA and edits the config within one poll.
        std::fs::write(&f.ca, "CA-V2").unwrap();
        std::fs::write(
            &f.cfg_path,
            with_ca(&VALID.replace("stack-a", "stack-b"), &f.ca),
        )
        .unwrap();
        f.poll().await;

        // Both events arrive, Config first, each carrying the new config.
        match f.next_event() {
            ReloadEvent::Config(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected a Config event first, got {other:?}"),
        }
        match f.next_event() {
            ReloadEvent::CaChanged(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected a CaChanged event, got {other:?}"),
        }
        // Exactly one of each: the loop-top CA check must not re-emit —
        // the baseline was already updated inside the Reload branch.
        f.assert_queue_empty();

        // Main's fold merges the batch into ONE notice carrying both the
        // new config and the identity-change flag (#245).
        let notice = crate::supervisor::fold_reload_events(vec![
            ReloadEvent::Config(f.current.clone()),
            ReloadEvent::CaChanged(f.current.clone()),
        ]);
        assert!(notice.ca_content_changed);
        assert_eq!(notice.config.client_id, "stack-b");

        let _ = std::fs::remove_file(&f.ca);
        let _ = std::fs::remove_file(&f.cfg_path);
    }

    #[tokio::test]
    async fn exactly_one_ca_changed_event_per_content_change() {
        // #245: check_ca_content updates the baseline as a side effect,
        // so each real content change yields exactly ONE CaChanged event
        // — no sticky re-emission across polls, no duplicates (the old
        // generation/ack protocol's entire reason to exist).
        let mut f = fixture("ca-once");

        // No change: no events at all.
        f.poll().await;
        f.assert_queue_empty();

        // First CA change: exactly one CaChanged event.
        std::fs::write(&f.ca, "CA-V2").unwrap();
        f.poll().await;
        match f.next_event() {
            ReloadEvent::CaChanged(cfg) => assert_eq!(cfg.client_id, "stack-a"),
            other => panic!("expected a CaChanged event, got {other:?}"),
        }
        f.assert_queue_empty();

        // The next poll sees no further change: no repeat emission.
        f.poll().await;
        f.assert_queue_empty();

        // A second real change: exactly one more event.
        std::fs::write(&f.ca, "CA-V3").unwrap();
        f.poll().await;
        assert!(matches!(f.next_event(), ReloadEvent::CaChanged(_)));
        f.assert_queue_empty();

        // Deletion (trust removed) is also exactly one change.
        std::fs::remove_file(&f.ca).unwrap();
        f.poll().await;
        assert!(matches!(f.next_event(), ReloadEvent::CaChanged(_)));
        f.assert_queue_empty();

        // A config-only change (CA untouched): exactly one Config event,
        // no CaChanged.
        std::fs::write(
            &f.cfg_path,
            with_ca(&VALID.replace("stack-a", "stack-b"), &f.ca),
        )
        .unwrap();
        f.poll().await;
        match f.next_event() {
            ReloadEvent::Config(cfg) => assert_eq!(cfg.client_id, "stack-b"),
            other => panic!("expected a Config event, got {other:?}"),
        }
        f.assert_queue_empty();

        let _ = std::fs::remove_file(&f.cfg_path);
    }

    #[tokio::test]
    async fn save_storm_coalesces_to_one_notice_via_fold() {
        // #245: several watcher events queued before main drains (a save
        // storm across poll intervals) fold into ONE notice — the last
        // config wins and the CA flag is OR-ed — so main performs one
        // classification and at most one teardown, not one per event.
        let mut f = fixture("storm");

        // Poll 1: config edit → Config event.
        std::fs::write(
            &f.cfg_path,
            with_ca(&VALID.replace("stack-a", "stack-b"), &f.ca),
        )
        .unwrap();
        f.poll().await;
        // Poll 2: CA revocation → CaChanged event.
        std::fs::write(&f.ca, "CA-V2").unwrap();
        f.poll().await;
        // Poll 3: another config edit → Config event.
        std::fs::write(
            &f.cfg_path,
            with_ca(&VALID.replace("stack-a", "stack-c"), &f.ca),
        )
        .unwrap();
        f.poll().await;

        // Drain everything main would fold in one batch.
        let mut events = Vec::new();
        while let Ok(event) = f.rx.try_recv() {
            events.push(event);
        }
        assert_eq!(events.len(), 3, "expected Config, CaChanged, Config");
        let notice = crate::supervisor::fold_reload_events(events);
        assert_eq!(notice.config.client_id, "stack-c", "last config wins");
        assert!(notice.ca_content_changed, "CA flag is OR-ed");

        let _ = std::fs::remove_file(&f.ca);
        let _ = std::fs::remove_file(&f.cfg_path);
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
            WatchOutcome::Invalid(e) => {
                assert!(matches!(e, ConfigError::Read(_)));
                assert!(e.to_string().contains("cannot read config"));
            }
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
}
