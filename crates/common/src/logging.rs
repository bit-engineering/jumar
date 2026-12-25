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

/// #115: sanitize a PEER-CONTROLLED string for logging. Control
/// characters are escaped visibly (no log forging via embedded
/// newlines or ANSI escapes) and the result is capped at `max_len`
/// bytes plus a truncation marker (no flooding via oversized fields).
/// Config-side strings never need this — only data that arrived from
/// the network (Result details, error headers, echoed route keys,
/// client labels).
pub fn sanitize_log_field(s: &str, max_len: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_control() {
            for e in c.escape_default() {
                if out.len() + e.len_utf8() > max_len {
                    out.push('…');
                    return out;
                }
                out.push(e);
            }
        } else {
            if out.len() + c.len_utf8() > max_len {
                out.push('…');
                return out;
            }
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_log_field;

    #[test]
    fn sanitize_escapes_control_characters() {
        // #115: no raw newlines/tabs/ANSI escapes may reach the log.
        assert_eq!(
            sanitize_log_field("a\nb\t\u{1b}[31mred", 256),
            "a\\nb\\t\\u{1b}[31mred"
        );
        assert_eq!(sanitize_log_field("plain string", 256), "plain string");
        assert_eq!(sanitize_log_field("", 256), "");
    }

    #[test]
    fn sanitize_caps_length_with_marker() {
        let long = "x".repeat(100);
        let out = sanitize_log_field(&long, 10);
        assert_eq!(out, format!("{}…", "x".repeat(10)));
        // Multibyte chars are never cut mid-character.
        let out = sanitize_log_field("ééééé", 5);
        assert!(out.starts_with("éé"));
        assert!(out.ends_with('…'));
    }
}
