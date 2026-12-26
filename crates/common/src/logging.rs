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
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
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

/// #141: characters that can forge or visually mislead log entries but are
/// NOT Unicode category Cc (so `char::is_control()` misses them):
/// - Zl/Zp line/paragraph separators (U+2028/U+2029) — treated as line
///   breaks by some consumers
/// - Cf format characters: bidi controls (U+202A–U+202E, U+2066–U+2069),
///   zero-width spaces/joiners/marks (U+200B–U+200F, U+061C), word joiner
///   and invisible operators (U+2060–U+2064), BOM (U+FEFF), soft hyphen
///   (U+00AD), interlinear annotations (U+FFF9–U+FFFB), variation
///   selectors (U+FE00–U+FE0F, U+180B–U+180D)
///
/// Rust's Debug escaping (`{:?}`) does not escape these either, so log
/// sites must not rely on `{:?}` for peer-controlled strings.
pub fn is_log_unsafe_char(c: char) -> bool {
    // #141/#158: the COMPLETE Unicode Cf (format control) set as of
    // Unicode 16.0, plus the Mongolian free variation selectors
    // (U+180B..U+180D, category Mn) the #141 list already covered. The
    // original hand-maintained partial list let U+0600, U+180E, the tag
    // characters and others through raw into logs and labels (#158).
    // Cf characters are invisible or reordering — they must never reach
    // logs unescaped or labels unvalidated. This includes ZWJ (U+200D)
    // and variation selectors (U+FE00..U+FE0F): labels built from emoji
    // ZWJ sequences are rejected — labels are operator-chosen
    // identifiers, and the strict rule keeps log integrity simple (see
    // CHANGELOG 0.4.0).
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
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
        if c.is_control() || is_log_unsafe_char(c) {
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

    #[test]
    fn sanitize_escapes_unicode_separators_and_bidi() {
        // #141: is_control() covers only Cc — these must be escaped too.
        assert_eq!(
            sanitize_log_field("a\u{2028}b\u{2029}c", 256),
            "a\\u{2028}b\\u{2029}c"
        );
        assert_eq!(
            sanitize_log_field("x\u{202E}y\u{2066}z", 256),
            "x\\u{202e}y\\u{2066}z"
        );
        assert_eq!(
            sanitize_log_field("a\u{200B}b\u{FEFF}c", 256),
            "a\\u{200b}b\\u{feff}c"
        );
        assert_eq!(
            sanitize_log_field("soft\u{00AD}hyphen", 256),
            "soft\\u{ad}hyphen"
        );
        // Ordinary international text passes through unchanged.
        assert_eq!(
            sanitize_log_field("Grüße aus München", 256),
            "Grüße aus München"
        );
    }

    #[test]
    fn sanitize_escapes_the_complete_cf_set() {
        // #158: the previously omitted Cf characters must be escaped
        // too — U+0600, U+180E, tag characters, Egyptian hieroglyph
        // format controls, shorthand controls, musical controls, …
        for c in [
            '\u{0600}',
            '\u{0605}',
            '\u{06DD}',
            '\u{070F}',
            '\u{0890}',
            '\u{08E2}',
            '\u{180E}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
            '\u{1BCA0}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E007F}',
        ] {
            let input = format!("a{c}b");
            let out = sanitize_log_field(&input, 256);
            assert!(
                out.starts_with("a\\u{"),
                "U+{:04X} must be escaped, got {out:?}",
                c as u32
            );
            assert!(out.ends_with('b'), "got {out:?}");
        }
        // …and ordinary letters/emoji without format controls pass.
        assert_eq!(sanitize_log_field("plain 🔒 ok", 256), "plain 🔒 ok");
    }
}
