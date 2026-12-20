//! Compile-time build information (#84): git commit, commit time and
//! working-tree state, captured by each binary's `build.rs` (shared logic
//! in `crates/build-support/git_info.rs`, included via `include!`) and
//! exported as `JUMAR_GIT_*` env vars.
//!
//! `env!` only sees the variables of the crate being compiled, so the
//! binaries read their own vars and pass the values in here. The first
//! log line after `logging::init` is the build info — a stale binary is
//! then obvious in every log and test output.

/// Build information captured at compile time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    /// Full git commit hash, or "unknown" when built outside a checkout.
    pub commit: String,
    /// ISO 8601 commit time, or "unknown".
    pub committed_at: String,
    /// Working-tree state: Some(true) = tracked files had uncommitted
    /// changes at build time, Some(false) = clean, None = unknown.
    pub dirty: Option<bool>,
}

impl BuildInfo {
    /// Build from the raw `JUMAR_GIT_*` values a binary's build.rs exported
    /// (`dirty` is the raw "0"/"1"/"unknown" flag).
    pub fn from_env(commit: &str, committed_at: &str, dirty: &str) -> Self {
        Self {
            commit: commit.to_string(),
            committed_at: committed_at.to_string(),
            dirty: match dirty {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            },
        }
    }

    /// Short commit hash for log lines (7 chars, like `git log --oneline`).
    fn short_commit(&self) -> String {
        self.commit.chars().take(7).collect()
    }

    /// One line for the first log message after start, e.g.
    /// `jumar-server 0.3.0 (git 8531a3b, committed 2026-12-20T19:44:12Z, clean)`.
    pub fn log_line(&self, app: &str) -> String {
        let state = match self.dirty {
            Some(true) => "modified",
            Some(false) => "clean",
            None => "unknown",
        };
        format!(
            "{app} {} (git {}, committed {}, {state})",
            crate::VERSION,
            self.short_commit(),
            self.committed_at
        )
    }
}

/// Log the build info as the first line after `logging::init` (#84).
/// The binary passes its own `JUMAR_GIT_*` env vars in (see module docs).
pub fn log_build_info(app: &str, commit: &str, committed_at: &str, dirty: &str) {
    crate::logging::info!(
        "{}",
        BuildInfo::from_env(commit, committed_at, dirty).log_line(app)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_tree_line() {
        let info = BuildInfo::from_env(
            "8531a3b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7",
            "2026-12-20T19:44:12Z",
            "0",
        );
        assert_eq!(
            info.log_line("jumar-server"),
            format!(
                "jumar-server {} (git 8531a3b, committed 2026-12-20T19:44:12Z, clean)",
                crate::VERSION
            )
        );
    }

    #[test]
    fn modified_tree_line() {
        let info = BuildInfo::from_env("8531a3b1c2d3e4f5", "2026-12-20T19:44:12Z", "1");
        assert!(info.log_line("jumar-client").ends_with(", modified)"));
        assert_eq!(info.dirty, Some(true));
    }

    #[test]
    fn unknown_outside_git_checkout() {
        let info = BuildInfo::from_env("unknown", "unknown", "unknown");
        assert_eq!(
            info.log_line("jumar-server"),
            format!(
                "jumar-server {} (git unknown, committed unknown, unknown)",
                crate::VERSION
            )
        );
        assert_eq!(info.dirty, None);
    }

    #[test]
    fn short_commit_truncates_to_seven_chars() {
        let info = BuildInfo::from_env("abcdef1234567890", "t", "0");
        assert_eq!(info.short_commit(), "abcdef1");
        // Shorter hashes (and "unknown") pass through unchanged.
        assert_eq!(
            BuildInfo::from_env("abc123", "t", "0").short_commit(),
            "abc123"
        );
    }
}
