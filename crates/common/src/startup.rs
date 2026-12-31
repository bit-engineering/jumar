//! Startup glue shared by both binaries: first-argument handling
//! (--version / --self-update [--force] / config path) and config file
//! loading. Kept in common so the server and client copies can never
//! drift apart.

use serde::de::DeserializeOwned;

use crate::config::ConfigError;
use crate::logging::{error, info, warn};
use crate::self_update::{breaking_refusal_message, self_update, UpdateOutcome};
use crate::VERSION;

/// What the first command-line argument means for startup.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// A flag (--version / --self-update) was handled; exit successfully.
    Exit,
    /// Handled, but with a failure — exit non-zero (refused self-update,
    /// invalid flag combination).
    ExitFailure,
    /// Continue startup with this config file path.
    Config(String),
}

/// Handle the first two arguments shared by both binaries: --version,
/// --self-update [--force], or a config file path (default per binary).
/// A failing or refused self-update prints and exits non-zero, exactly as
/// the per-binary copies did. --force is only valid with --self-update.
pub fn parse_arg(
    app: &str,
    arg: Option<String>,
    arg2: Option<String>,
    default_config: &str,
) -> Action {
    // --force is only valid together with --self-update.
    let force = match (arg.as_deref(), arg2.as_deref()) {
        (Some("--self-update"), Some("--force")) => true,
        (Some("--self-update"), Some(other)) => {
            eprintln!("unknown argument '{other}' (expected --force)");
            return Action::ExitFailure;
        }
        (Some("--self-update"), None) => false,
        (_, Some("--force")) | (Some("--force"), _) => {
            eprintln!("--force is only valid together with --self-update");
            return Action::ExitFailure;
        }
        _ => false,
    };
    match arg.as_deref() {
        Some("--version") => {
            println!("{app} {VERSION}");
            Action::Exit
        }
        Some("--self-update") => {
            match self_update(app, force) {
                Ok(UpdateOutcome::AlreadyLatest) => {
                    println!("{app} {VERSION} is already the latest release")
                }
                Ok(UpdateOutcome::Updated { from, to }) => {
                    println!("updated {app} {from} -> {to}; restart to run the new version")
                }
                Ok(UpdateOutcome::RefusedBreaking { from, to, url }) => {
                    eprintln!("{}", breaking_refusal_message(app, &from, &to, &url));
                    return Action::ExitFailure;
                }
                Err(e) => {
                    eprintln!("self-update failed: {}", crate::logging::error_chain(&e));
                    return Action::ExitFailure;
                }
            }
            Action::Exit
        }
        other => Action::Config(
            other
                .map(str::to_string)
                .unwrap_or_else(|| default_config.to_string()),
        ),
    }
}

/// warn if the config file is readable by group/others — it contains
/// the plaintext token, so file permissions are its only protection.
/// Call AFTER logging::init (pre-init warn! would be dropped).
/// No-op on non-unix platforms.
pub fn warn_if_config_exposed(path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                // follow-up: the non-root client image (uid 65534)
                // needs its bind-mounted config readable by that uid —
                // plain "chmod 600" would break it, so name the alternative.
                warn!(
                    "config {path} is readable by group/others (mode {mode:o}) — it contains the plaintext token; chmod 600 recommended (bind-mounted client config for the non-root client image: chown 65534:65534 and keep 600)"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Parse config BYTES: UTF-8 check + TOML decode of the very bytes
/// given. The reload watcher compares file CONTENT and must parse what
/// it compared — re-reading the path could see different bytes than
/// the comparison saw (write race). Shared by both loaders below and
/// the client reload path, so the UTF-8/parse steps cannot drift.
///
/// parse errors never echo the source line — a typo on a
/// `token = "..."` line would otherwise print the token to stderr
/// (journald / docker logs). The message + line number are kept for
/// diagnosability; the source text is not.
pub fn parse_config_bytes<T: DeserializeOwned>(
    bytes: &[u8],
    source: &str,
) -> Result<T, ConfigError> {
    let raw = std::str::from_utf8(bytes).map_err(|e| {
        ConfigError::read(format!("config {source} is not valid UTF-8")).caused_by(e)
    })?;
    load_config_str(raw, source)
}

/// Read + parse a config file in one step, sync variant: capped,
/// FIFO-safe read (fsutil::read_file_capped — nonblocking open, fstat
/// type check on the opened descriptor, size cap) followed by
/// [`parse_config_bytes`]. Returns the parsed config AND the raw
/// bytes, so a caller seeding a reload baseline holds exactly what
/// was parsed. Display carries context only; the caller prints the
/// full chain via `logging::error_chain` and exits.
pub fn load_config_bytes<T: DeserializeOwned>(path: &str) -> Result<(T, Vec<u8>), ConfigError> {
    let bytes = crate::fsutil::read_file_capped(path, crate::fsutil::MAX_CONFIG_BYTES)
        .map_err(|e| ConfigError::read(format!("cannot read config {path}")).caused_by(e))?;
    let config = parse_config_bytes(&bytes, path)?;
    Ok((config, bytes))
}

/// Async variant of [`load_config_bytes`] for tokio contexts: the
/// whole open + fstat + capped read runs inside fsutil's READ_TIMEOUT
/// deadline, so a stalled filesystem returns an error instead of
/// parking the starting process.
pub async fn load_config_bytes_async<T: DeserializeOwned>(
    path: &str,
) -> Result<(T, Vec<u8>), ConfigError> {
    let bytes = crate::fsutil::read_file_capped_async(path, crate::fsutil::MAX_CONFIG_BYTES)
        .await
        .map_err(|e| ConfigError::read(format!("cannot read config {path}")).caused_by(e))?;
    let config = parse_config_bytes(&bytes, path)?;
    Ok((config, bytes))
}

/// A TOML decode error sanitized for the cause chain: neither the
/// crate's Display (renders the offending source line) nor its
/// message() (serde embeds offending VALUES — enum variants,
/// numbers, secrets pasted into the wrong field, escaped newlines
/// for log forging) may travel into the logs. The cause carries only
/// a static CATEGORY; the line/column live in the top-level message.
#[derive(Debug)]
struct SanitizedTomlError(&'static str);

impl std::fmt::Display for SanitizedTomlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SanitizedTomlError {}

/// The static error category for a TOML decode message. serde and
/// toml embed offending values into their messages, so only known
/// static prefixes are allowlisted (the value that follows the
/// prefix is NOT copied); anything unrecognized collapses to a
/// generic category.
fn toml_error_category(message: &str) -> &'static str {
    const CATEGORIES: &[&str] = &[
        "missing field",
        "unknown field",
        "duplicate field",
        "invalid type",
        "invalid value",
        "invalid length",
        "unknown variant",
        "expected value",
        "expected ident",
    ];
    CATEGORIES
        .iter()
        .find(|c| message.starts_with(**c))
        .copied()
        .unwrap_or("unclassified decode error")
}

/// Parse a config from a string already read by the caller (the
/// reload watcher compares file CONTENT and must parse the very bytes it
/// compared — re-reading the path could see different bytes than the
/// comparison saw, latching an unapplied config after a write race).
/// `source` names the origin in error messages (usually the path).
pub fn load_config_str<T: DeserializeOwned>(raw: &str, source: &str) -> Result<T, ConfigError> {
    toml::from_str(raw).map_err(|e| {
        let position = e.span().and_then(|s| raw.get(..s.start)).map(|prefix| {
            let line = prefix.matches('\n').count() + 1;
            let column = prefix.len() - prefix.rfind('\n').map_or(0, |i| i + 1) + 1;
            (line, column)
        });
        let message = match position {
            Some((l, c)) => format!("invalid config {source}: line {l}, column {c}"),
            None => format!("invalid config {source}"),
        };
        // the cause travels as a static category only (see
        // SanitizedTomlError): neither the toml Display (source
        // line) nor the serde message (offending values) may reach
        // the logs.
        ConfigError::parse(message).caused_by(SanitizedTomlError(toml_error_category(e.message())))
    })
}

/// one shared SIGTERM/SIGINT handler for both binaries.
/// Installed early so `docker stop` does not wait out the SIGKILL grace
/// period (the client usually runs as PID 1, where the kernel delivers
/// signals only to PID 1 when a handler is installed). Direct exit is
/// fine: the server's routing table is in-memory (clients re-register on
/// reconnect) and the client is stateless (redials on next start).
///
/// Both handlers are installed SYNCHRONOUSLY and a registration
/// failure is returned to startup — it must fail loudly there, not
/// panic inside a detached task and leave the process running
/// without a shutdown handler.
#[cfg(unix)]
pub fn spawn_exit_on_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => info!("SIGTERM received, shutting down"),
            _ = int.recv() => info!("SIGINT received, shutting down"),
        }
        std::process::exit(0);
    });
    Ok(())
}

/// How a supervised long-running task's termination is handled.
pub enum SupervisePolicy {
    /// Log and exit(1) so the operator's supervisor (systemd/Docker)
    /// restarts the process — for critical singletons whose silent death
    /// degrades the service (arbiter, accept loops, config watcher).
    ExitProcess,
    /// Log only — for non-critical background tasks (edge-log flusher).
    LogOnly,
}

/// Classification of a joined task's end — pure so it is testable.
pub enum TaskEnd {
    Returned,
    Panicked(String),
    Cancelled,
}

pub fn classify_task_end(result: Result<(), tokio::task::JoinError>) -> TaskEnd {
    match result {
        Ok(()) => TaskEnd::Returned,
        Err(e) if e.is_panic() => TaskEnd::Panicked(e.to_string()),
        Err(_) => TaskEnd::Cancelled,
    }
}

/// Supervise a long-running spawned task. For these tasks ANY
/// termination is abnormal: without supervision a panic degrades silently
/// (dead arbiter → misleading "arbitration in progress" errors, dead
/// accept loop → silent listener, dead watcher → the CPU spin).
/// Panics and unexpected returns are logged at error level; with
/// ExitProcess the process also exits(1) so systemd/Docker restarts it.
/// Cancellation is the normal runtime-shutdown path and stays silent.
pub fn supervise(
    name: impl Into<String>,
    handle: tokio::task::JoinHandle<()>,
    policy: SupervisePolicy,
) {
    let name = name.into();
    tokio::spawn(async move {
        let msg = match classify_task_end(handle.await) {
            TaskEnd::Returned => format!("supervised task {name} returned unexpectedly"),
            TaskEnd::Panicked(m) => format!("supervised task {name} panicked: {m}"),
            TaskEnd::Cancelled => return,
        };
        error!("{msg}");
        if matches!(policy, SupervisePolicy::ExitProcess) {
            std::process::exit(1);
        }
    });
}

/// Supervision for HIGH-VOLUME per-connection tasks: an ordinary
/// return is the expected end of a connection (silent) and cancellation
/// is the runtime-shutdown path (silent) — only a PANIC is fatal. A
/// panicked connection task skipped the domain cleanup (arbiter
/// deregistration, route removal, generation pruning, visitor
/// shutdown), so the process exits(1) and systemd/Docker restarts it,
/// clearing the stranded in-memory state instead of leaving it
/// half-updated. (The singleton `supervise` cannot be reused here: it
/// treats an ordinary return as unexpected, which for per-connection
/// tasks is every normal connection close.)
pub fn supervise_connection(name: impl Into<String>, handle: tokio::task::JoinHandle<()>) {
    let name = name.into();
    tokio::spawn(async move {
        if let TaskEnd::Panicked(m) = classify_task_end(handle.await) {
            error!("supervised connection task {name} panicked: {m}");
            std::process::exit(1);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_task_end_distinguishes_return_panic_cancel() {
        // the supervision decision logic, driven with real JoinErrors.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let h = rt.spawn(async {});
        assert!(matches!(
            classify_task_end(rt.block_on(h)),
            TaskEnd::Returned
        ));
        let h = rt.spawn(async {
            panic!("boom");
        });
        let err = rt.block_on(h).unwrap_err();
        assert!(matches!(classify_task_end(Err(err)), TaskEnd::Panicked(_)));
        let h = rt.spawn(async {
            std::future::pending::<()>().await;
        });
        h.abort();
        let err = rt.block_on(h).unwrap_err();
        assert!(matches!(classify_task_end(Err(err)), TaskEnd::Cancelled));
    }

    #[test]
    fn version_flag_exits() {
        assert_eq!(
            parse_arg(
                "jumar-server",
                Some("--version".to_string()),
                None,
                "server.toml"
            ),
            Action::Exit
        );
    }

    #[test]
    fn config_path_passthrough_and_default() {
        assert_eq!(
            parse_arg(
                "jumar-client",
                Some("my.toml".to_string()),
                None,
                "client.toml"
            ),
            Action::Config("my.toml".to_string())
        );
        assert_eq!(
            parse_arg("jumar-client", None, None, "client.toml"),
            Action::Config("client.toml".to_string())
        );
    }

    #[test]
    fn force_without_self_update_is_rejected() {
        // --force alone, with --version, with a config path, or as
        // the only argument — all exit non-zero with a clear message.
        assert_eq!(
            parse_arg(
                "jumar-server",
                Some("--force".to_string()),
                None,
                "server.toml"
            ),
            Action::ExitFailure
        );
        assert_eq!(
            parse_arg(
                "jumar-server",
                Some("--version".to_string()),
                Some("--force".to_string()),
                "server.toml"
            ),
            Action::ExitFailure
        );
        assert_eq!(
            parse_arg(
                "jumar-server",
                Some("server.toml".to_string()),
                Some("--force".to_string()),
                "server.toml"
            ),
            Action::ExitFailure
        );
        assert_eq!(
            parse_arg(
                "jumar-server",
                None,
                Some("--force".to_string()),
                "server.toml"
            ),
            Action::ExitFailure
        );
    }

    #[test]
    fn self_update_with_unknown_second_arg_is_rejected() {
        assert_eq!(
            parse_arg(
                "jumar-server",
                Some("--self-update".to_string()),
                Some("--bogus".to_string()),
                "server.toml"
            ),
            Action::ExitFailure
        );
    }

    #[test]
    fn load_config_reads_toml() {
        #[derive(serde::Deserialize)]
        struct C {
            name: String,
        }
        let path =
            std::env::temp_dir().join(format!("jumar-startup-ok-{}.toml", std::process::id()));
        std::fs::write(&path, "name = \"x\"\n").unwrap();
        let (c, bytes): (C, Vec<u8>) = load_config_bytes(path.to_str().unwrap()).unwrap();
        assert_eq!(c.name, "x");
        assert_eq!(bytes, b"name = \"x\"\n");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_config_errors_carry_context() {
        let err = load_config_bytes::<serde_json::Value>("/nonexistent/jumar.toml").unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
        assert!(
            crate::logging::error_chain(&err)
                .starts_with("cannot read config /nonexistent/jumar.toml:"),
            "{err}"
        );

        let path =
            std::env::temp_dir().join(format!("jumar-startup-bad-{}.toml", std::process::id()));
        std::fs::write(&path, "not = [valid").unwrap();
        let err = load_config_bytes::<serde_json::Value>(path.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        assert!(
            crate::logging::error_chain(&err).starts_with("invalid config"),
            "{err}"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_config_errors_never_echo_source_lines() {
        // a typo ON the token line must not print the token — parse
        // errors never echo source lines.
        #[derive(serde::Deserialize, Debug)]
        struct C {
            #[allow(dead_code)]
            token: String,
        }
        let path =
            std::env::temp_dir().join(format!("jumar-startup-secret-{}.toml", std::process::id()));
        std::fs::write(&path, "token \"sup3r-s3cret-value\"\n").unwrap();
        let err = load_config_bytes::<C>(path.to_str().unwrap()).unwrap_err();
        // the printed text is the whole chain (top-level print sites use
        // error_chain) — neither may echo the source line.
        let printed = crate::logging::error_chain(&err);
        assert!(
            !printed.contains("sup3r-s3cret-value"),
            "error chain echoes the source line: {printed}"
        );
        assert!(
            !err.to_string().contains("sup3r-s3cret-value"),
            "error echoes the source line: {err}"
        );
        // Diagnosability is kept: message + line number.
        assert!(printed.contains("line 1"), "{printed}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_config_causes_never_embed_values() {
        // serde embeds offending VALUES into its messages (enum
        // variants, numbers); the cause chain must carry only a
        // static category — no secret disclosure, no newline forging.
        #[derive(serde::Deserialize, Debug)]
        #[allow(dead_code)]
        enum Mode {
            Fast,
            Slow,
        }
        #[derive(serde::Deserialize, Debug)]
        struct C {
            #[allow(dead_code)]
            mode: Mode,
            #[allow(dead_code)]
            port: String,
        }

        // secret enum variant with an escaped newline (log forging).
        let err = load_config_str::<C>(
            "mode = \"sup3r-s3cret\\nforged-entry\"\nport = \"x\"\n",
            "t.toml",
        )
        .unwrap_err();
        let printed = crate::logging::error_chain(&err);
        assert!(!printed.contains("sup3r-s3cret"), "{printed}");
        assert!(!printed.contains("forged-entry"), "{printed}");
        assert_eq!(
            printed.matches('\n').count(),
            0,
            "cause chain must stay one log line: {printed:?}"
        );
        // the static category survives for diagnosability.
        assert!(printed.contains("unknown variant"), "{printed}");

        // numeric value in the wrong field.
        let err = load_config_str::<C>("mode = \"Fast\"\nport = 12345\n", "t.toml").unwrap_err();
        let printed = crate::logging::error_chain(&err);
        assert!(!printed.contains("12345"), "{printed}");
        assert!(printed.contains("invalid type"), "{printed}");

        // an unrecognized message collapses to the generic category.
        assert_eq!(
            toml_error_category("some future toml message with secrets"),
            "unclassified decode error"
        );
    }
}
