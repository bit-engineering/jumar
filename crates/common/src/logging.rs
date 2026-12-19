//! Structured logging facade (#4): one [log] config section for both
//! binaries, tracing under the hood, human-readable by default and JSON
//! on demand. Call sites use the re-exported tracing macros
//! (`jumar_common::logging::{info, warn, error, ..}`).

use serde::Deserialize;

pub use tracing::{debug, error, info, trace, warn};

/// Log output format (#4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Plain text lines (default) — journald/docker-logs friendly.
    #[default]
    Human,
    /// One JSON object per line — log-aggregator friendly.
    Json,
}

/// Minimum log level (#4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl From<LogLevel> for tracing::Level {
    fn from(l: LogLevel) -> Self {
        match l {
            LogLevel::Error => tracing::Level::ERROR,
            LogLevel::Warn => tracing::Level::WARN,
            LogLevel::Info => tracing::Level::INFO,
            LogLevel::Debug => tracing::Level::DEBUG,
            LogLevel::Trace => tracing::Level::TRACE,
        }
    }
}

/// Logging settings, shared by server and client config (#4).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub format: LogFormat,
    pub level: LogLevel,
}

/// Install the global subscriber. Call once per process, after the config
/// is loaded and validated. Logs go to stderr without ANSI colors
/// (journald and docker logs capture both streams and show raw escapes).
pub fn init(log: &LogConfig) {
    let level: tracing::Level = log.level.into();
    match log.format {
        LogFormat::Human => tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_max_level(level)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init(),
    }
}
