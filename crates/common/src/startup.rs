//! Startup glue shared by both binaries: first-argument handling
//! (--version / --self-update / config path) and config file loading.
//! Kept in common so the server and client copies can never drift apart.

use serde::de::DeserializeOwned;

use crate::self_update::{self_update, UpdateOutcome};
use crate::VERSION;

/// What the first command-line argument means for startup.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// A flag (--version / --self-update) was handled; exit successfully.
    Exit,
    /// Continue startup with this config file path.
    Config(String),
}

/// Handle the first argument shared by both binaries: --version,
/// --self-update, or a config file path (default per binary). A failing
/// self-update prints and exits the process, exactly as the per-binary
/// copies did.
pub fn parse_arg(app: &str, arg: Option<String>, default_config: &str) -> Action {
    match arg.as_deref() {
        Some("--version") => {
            println!("{app} {VERSION}");
            Action::Exit
        }
        Some("--self-update") => {
            match self_update(app) {
                Ok(UpdateOutcome::AlreadyLatest) => {
                    println!("{app} {VERSION} is already the latest release")
                }
                Ok(UpdateOutcome::Updated { from, to }) => {
                    println!("updated {app} {from} -> {to}; restart to run the new version")
                }
                Err(e) => {
                    eprintln!("self-update failed: {e}");
                    std::process::exit(1);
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

/// Read and parse a TOML config file. The error string carries the exact
/// message the binaries printed before this was shared; the caller prints
/// it and exits.
pub fn load_config<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read config {path}: {e}"))?;
    toml::from_str(&raw).map_err(|e| format!("invalid config {path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_exits() {
        assert_eq!(
            parse_arg("jumar-server", Some("--version".to_string()), "server.toml"),
            Action::Exit
        );
    }

    #[test]
    fn config_path_passthrough_and_default() {
        assert_eq!(
            parse_arg("jumar-client", Some("my.toml".to_string()), "client.toml"),
            Action::Config("my.toml".to_string())
        );
        assert_eq!(
            parse_arg("jumar-client", None, "client.toml"),
            Action::Config("client.toml".to_string())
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
        let c: C = load_config(path.to_str().unwrap()).unwrap();
        assert_eq!(c.name, "x");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_config_errors_carry_context() {
        let err = load_config::<serde_json::Value>("/nonexistent/jumar.toml").unwrap_err();
        assert!(
            err.starts_with("cannot read config /nonexistent/jumar.toml:"),
            "{err}"
        );

        let path =
            std::env::temp_dir().join(format!("jumar-startup-bad-{}.toml", std::process::id()));
        std::fs::write(&path, "not = [valid").unwrap();
        let err = load_config::<serde_json::Value>(path.to_str().unwrap()).unwrap_err();
        assert!(err.starts_with("invalid config"), "{err}");
        std::fs::remove_file(&path).ok();
    }
}
