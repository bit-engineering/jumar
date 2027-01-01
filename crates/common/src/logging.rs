//! Structured logging facade: one [log] config section for both
//! binaries, tracing under the hood, human-readable by default and JSON
//! on demand. Call sites use the re-exported tracing macros
//! (`jumar_common::logging::{info, warn, error, ..}`).

use serde::Deserialize;

pub use tracing::{debug, error, info, trace, warn};

/// Render an error with its whole cause chain as "context: cause: root".
/// Display texts carry context only — the cause travels in `source`
/// (docs/CODING-STYLE.md) — so top-level print sites use this helper to
/// show the full chain instead of the bare Display text.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Plain text lines (default) — journald/docker-logs friendly.
    #[default]
    Human,
    /// One JSON object per line — log-aggregator friendly.
    Json,
}

/// Minimum log level.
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

/// Logging settings, shared by server and client config.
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

/// characters that can forge or visually mislead log entries but are
/// NOT Unicode category Cc (so `char::is_control()` misses them):
/// - Zl/Zp line/paragraph separators (U+2028/U+2029) — treated as line
///   breaks by some consumers
/// - Cf format characters: bidi controls (U+202A–U+202E, U+2066–U+2069),
///   zero-width spaces/joiners/marks (U+200B–U+200F, U+061C), word joiner
///   and invisible operators (U+2060–U+2064), BOM (U+FEFF), soft hyphen
///   (U+00AD), interlinear annotations (U+FFF9–U+FFFB), variation
///   selectors (U+FE00–U+FE0F, U+180B–U+180D and U+180F,
///   U+E0100–U+E01EF)
///
/// Rust's Debug escaping (`{:?}`) does not escape these either, so log
/// sites must not rely on `{:?}` for peer-controlled strings.
pub fn is_log_unsafe_char(c: char) -> bool {
    // the COMPLETE Unicode Cf (format control) set as of
    // Unicode 16.0, plus the variation selectors outside Cf:
    // Mongolian free variation selectors (U+180B..U+180D and U+180F)
    // and the supplementary variation selectors (U+E0100..U+E01EF),
    // all category Mn — the complete VariationSelectors.txt set.
    // U+180E (Mongolian vowel separator, Cf) sits inside the
    // 180B..=180F range and is covered with it. The original
    // hand-maintained partial list let U+0600, U+180E, the tag
    // characters and others through raw into logs and labels.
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
            | '\u{180B}'..='\u{180F}'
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
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// sanitize a PEER-CONTROLLED string for logging. Control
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

/// Decision for one log event under a [`LogBudget`].
pub enum LogDecision {
    /// Log this event; `count` is the 1-based event number so far.
    Log { count: u64 },
    /// Log the one-time suppression notice.
    Suppress,
    /// Do not log this event.
    Silent,
}

/// Per-connection log budget: one type for the rate-limit shapes
/// used across both binaries, so each site states its policy instead of
/// hand-rolling counter comparisons.
///
/// - `first_then_suppress(n)`: log the first n events, then one
///   suppression notice, then silence — for peer-controlled detail
///   strings (Result frames).
/// - `every_k(k)`: log the first event, then every k-th, with the
///   running total available as `count` — for unknown message types
///   (PROTOCOL.md §3.3).
pub enum LogBudget {
    FirstThenSuppress { first: u64, count: u64 },
    EveryK { every: u64, count: u64 },
}

impl LogBudget {
    pub fn first_then_suppress(first: u64) -> Self {
        LogBudget::FirstThenSuppress { first, count: 0 }
    }

    pub fn every_k(every: u64) -> Self {
        LogBudget::EveryK { every, count: 0 }
    }

    /// Advance the budget by one event and return what to log.
    pub fn check(&mut self) -> LogDecision {
        match self {
            LogBudget::FirstThenSuppress { first, count } => {
                *count = count.saturating_add(1);
                if *count <= *first {
                    LogDecision::Log { count: *count }
                } else if *count == first.saturating_add(1) {
                    LogDecision::Suppress
                } else {
                    LogDecision::Silent
                }
            }
            LogBudget::EveryK { every, count } => {
                *count = count.saturating_add(1);
                if *count == 1 || (*every > 0 && count.is_multiple_of(*every)) {
                    LogDecision::Log { count: *count }
                } else {
                    LogDecision::Silent
                }
            }
        }
    }
}

/// Per-connection log budgets for peer-controlled frame content,
/// shared by both roles so the flooding protection cannot drift
/// apart: unknown message types (first, then every 64th with the
/// running total — PROTOCOL.md §3.3, metrics remain a non-goal) and
/// Result details (first 8, then one suppression notice, then
/// silence). Each driver keeps ONE field of this type instead of a
/// copied budget pair.
pub struct PeerReport {
    unknown: LogBudget,
    result: LogBudget,
}

impl PeerReport {
    pub fn new() -> Self {
        Self {
            unknown: LogBudget::every_k(64),
            result: LogBudget::first_then_suppress(8),
        }
    }

    /// Log a peer-controlled Result detail, sanitized (no log forging
    /// via control chars, no oversized fields) and rate-limited per
    /// connection — a malicious peer cannot flood the log with
    /// nonterminal Result frames. `prefix` is the role's connection
    /// context (e.g. `format_args!("control {peer}")`), taken as
    /// Display so a silent budget costs no allocation.
    pub fn log_result(
        &mut self,
        prefix: impl std::fmt::Display,
        code: i32,
        detail: &str,
        in_reply_to: u32,
    ) {
        match self.result.check() {
            LogDecision::Log { .. } => {
                warn!(
                    "{prefix}: Result from peer (code {code}, in_reply_to {in_reply_to}): {}",
                    sanitize_log_field(detail, 256)
                );
            }
            LogDecision::Suppress => {
                warn!("{prefix}: further Result details from this peer are not logged");
            }
            LogDecision::Silent => {}
        }
    }

    /// Log a skipped unknown message type, rate-limited per connection.
    pub fn log_unknown(
        &mut self,
        prefix: impl std::fmt::Display,
        msg_type: u8,
        seq: u32,
        len: usize,
    ) {
        if let LogDecision::Log { count } = self.unknown.check() {
            warn!(
                "{prefix}: skipped unknown message type {msg_type:#04x} (seq {seq}, {len} B){}",
                if count > 1 {
                    format!(" — {count} total")
                } else {
                    String::new()
                }
            );
        }
    }
}

impl Default for PeerReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Atomic countdown budget shared across tasks: `take`
/// returns true while budget remains (saturating, never wraps). Used
/// where one connection's warning budget is drawn from several stream
/// tasks concurrently.
pub struct LogTokens {
    remaining: std::sync::atomic::AtomicU64,
}

impl LogTokens {
    pub fn new(budget: u64) -> Self {
        LogTokens {
            remaining: std::sync::atomic::AtomicU64::new(budget),
        }
    }

    pub fn take(&self) -> bool {
        use std::sync::atomic::Ordering;
        let mut cur = self.remaining.load(Ordering::Relaxed);
        loop {
            if cur == 0 {
                return false;
            }
            match self.remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Current remaining budget (inspection/testing helper).
    pub fn remaining(&self) -> u64 {
        self.remaining.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::{sanitize_log_field, LogBudget, LogDecision, LogTokens};

    #[test]
    fn sanitize_escapes_control_characters() {
        // no raw newlines/tabs/ANSI escapes may reach the log.
        assert_eq!(
            sanitize_log_field("a\nb\t\u{1b}[31mred", 256),
            "a\\nb\\t\\u{1b}[31mred"
        );
        assert_eq!(sanitize_log_field("plain string", 256), "plain string");
        assert_eq!(sanitize_log_field("", 256), "");
    }

    #[test]
    fn sanitize_escapes_supplementary_variation_selectors() {
        // U+E0100–U+E01EF (category Mn, outside Cf) must not reach
        // the log raw — both range boundaries are escaped.
        let out = sanitize_log_field("a\u{E0100}b\u{E01EF}c", 256);
        assert!(!out.contains('\u{E0100}'), "{out:?}");
        assert!(!out.contains('\u{E01EF}'), "{out:?}");
        assert!(out.contains("\\u{e0100}"), "{out:?}");
        assert!(out.contains("\\u{e01ef}"), "{out:?}");
        // ordinary text around them passes through unchanged.
        assert!(out.starts_with('a'));
        assert!(out.ends_with('c'));
    }

    #[test]
    fn sanitize_escapes_mongolian_variation_selectors() {
        // U+180B..U+180D and U+180F (category Mn, outside Cf) are the
        // Mongolian free variation selectors — the complete
        // VariationSelectors.txt set together with FE00..FE0F and
        // E0100..E01EF. Both range boundaries and the FVS4 gap entry
        // are escaped.
        for c in ['\u{180B}', '\u{180D}', '\u{180F}'] {
            let out = sanitize_log_field(&format!("a{c}b"), 256);
            assert!(
                !out.contains(c),
                "U+{:04X} reached the log raw: {out:?}",
                c as u32
            );
            assert!(out.contains("\\u{"), "{out:?}");
        }
        // U+180E (Cf) sits inside the same range and is escaped too.
        let out = sanitize_log_field("a\u{180E}b", 256);
        assert!(!out.contains('\u{180E}'), "{out:?}");
    }

    #[test]
    fn log_budget_first_then_suppress() {
        let mut b = LogBudget::first_then_suppress(2);
        assert!(matches!(b.check(), LogDecision::Log { count: 1 }));
        assert!(matches!(b.check(), LogDecision::Log { count: 2 }));
        assert!(matches!(b.check(), LogDecision::Suppress));
        for _ in 0..10 {
            assert!(matches!(b.check(), LogDecision::Silent));
        }
    }

    #[test]
    fn log_budget_every_k() {
        let mut b = LogBudget::every_k(3);
        assert!(matches!(b.check(), LogDecision::Log { count: 1 }));
        assert!(matches!(b.check(), LogDecision::Silent));
        assert!(matches!(b.check(), LogDecision::Log { count: 3 }));
        assert!(matches!(b.check(), LogDecision::Silent));
        assert!(matches!(b.check(), LogDecision::Silent));
        assert!(matches!(b.check(), LogDecision::Log { count: 6 }));
    }

    #[test]
    fn log_tokens_saturate_and_never_wrap() {
        let t = LogTokens::new(2);
        assert!(t.take());
        assert!(t.take());
        assert!(!t.take());
        assert!(!t.take());
        assert_eq!(t.remaining(), 0);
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
        // is_control() covers only Cc — these must be escaped too.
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
        // the full Cf range is escaped — U+0600, U+180E, tag characters, Egyptian hieroglyph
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
