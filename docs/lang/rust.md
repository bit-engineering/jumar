# Rust style

> **Audience:** everyone writing or reviewing Rust code in a repo that points to this file via a `[sync]` pointer. Seed: jumar's rules.

**Be fmt-clean before every push: run `cargo fmt --all`. CI gates with `cargo fmt --check`.**

On an already-fmt-clean tree, `cargo fmt --all` is a no-op for untouched files — it only reformats what actually deviates, so it does not obscure diffs. File-only `rustfmt --edition 2021 <file>` stays available for deliberate formatting of touched files, but the pre-push gate is workspace-wide.

## Gates (seed: jumar)

- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings` — zero warnings required.
- `cargo fmt --check`

## Conventions (seed: jumar)

- Adding a struct field breaks test helpers using struct literals — the compiler finds them; update helpers in the same commit.
- Thread new state through helper functions as parameters rather than growing implicit context.
