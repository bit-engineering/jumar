#!/usr/bin/env bash
# comment-ratchet.sh — guards the rule "code states the invariant, not
# the history" (docs/CODING-STYLE.md). Run with bash (CI does).
#
# 1. Hard-fails on broken-artifact patterns left behind by mechanical
#    comment cleanups (mangled references, dangling decision labels).
# 2. Counts issue-reference occurrences (#nnn) in crates/ and fails when
#    the non-allowlisted count exceeds BASELINE. Lines matching a pattern
#    in the allowlist file are exempt (deliberate pointers, reviewed in
#    PRs). The baseline starts at the post-sweep value and may only go
#    DOWN: lower it after each sweep, never raise it to make room.
#
# Scope: crates/ Rust sources. Commit messages and docs are out of scope.
set -euo pipefail
cd "$(dirname "$0")/.."

BASELINE=0
ALLOWLIST="scripts/comment-ratchet-allowlist.txt"

fail=0

# --- 1. artifact patterns (fixed strings unless noted) -------------------
check_fixed() {
    local pat="$1"
    local hits
    hits=$(grep -rnF -e "$pat" crates/ --include='*.rs' || true)
    if [ -n "$hits" ]; then
        echo "comment-ratchet: artifact pattern found: $(printf '%q' "$pat")"
        echo "$hits"
        fail=1
    fi
}
check_regex() {
    local pat="$1"
    local hits
    hits=$(grep -rnE -e "$pat" crates/ --include='*.rs' || true)
    if [ -n "$hits" ]; then
        echo "comment-ratchet: artifact pattern found: $pat"
        echo "$hits"
        fail=1
    fi
}

check_fixed ' / / '
check_fixed 'see .)'
check_regex '\(D[0-9]\)'
check_regex 'decision [0-9]'
check_regex 'step [0-9]'
check_regex 'round-[0-9]'
check_fixed 'per ;'
check_fixed '(class).'
# mangled-reference remnants of mechanical cleanups
check_fixed ', /)'
check_fixed 'since ;'
check_fixed '(issues,)'
# a doc line that is nothing but "///." (severed sentence remnant)
check_regex '^[[:space:]]*///\.[[:space:]]*$'
# issue-reference narration at the START of a comment line — code states
# the invariant, not the history (CODING-STYLE.md); mid-comment
# back-references for accepted residuals go through the allowlist count
# below instead.
check_regex '^[[:space:]]*//+[[:space:]]*#[0-9]'

# --- 2. issue-reference occurrences ---------------------------------------
# \b after the digits excludes Rust format specifiers like {:#04x}.
# The allowlist file's comments (; lines) and blank lines are stripped
# into a temp file first — as fixed-string patterns an empty line would
# match (and exempt) everything. Comment marker is ; because the
# patterns themselves start with #.
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
grep -vE '^[[:space:]]*(;|$)' "$ALLOWLIST" > "$tmp" || true

matches=$(grep -rnE '#[0-9]{2,}\b' crates/ --include='*.rs' || true)
if [ -n "$matches" ] && [ -s "$tmp" ]; then
    matches=$(printf '%s\n' "$matches" | grep -vF -f "$tmp" || true)
fi
count=$( { printf '%s\n' "$matches" | grep -oE '#[0-9]{2,}\b' || true; } | wc -l | tr -d ' ')

if [ "$count" -gt "$BASELINE" ]; then
    echo "comment-ratchet: $count non-allowlisted issue references in crates/ (baseline $BASELINE)."
    echo "Code states the invariant, not the history — rewrite the comment."
    echo "Deliberate pointers belong in $ALLOWLIST (reviewed in PRs)."
    printf '%s\n' "$matches"
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "comment-ratchet: ok ($count non-allowlisted issue references, baseline $BASELINE)"
