# Rust style

> **Audience:** everyone writing or reviewing Rust code in a repo that points to this file via a `[sync]` pointer. Seed: jumar's rules.

**Be fmt-clean before every push: run `cargo fmt --all`.** On an already-fmt-clean tree this is a no-op for untouched files — it only reformats what actually deviates; CI gates with `cargo fmt --check`. *(Local modification per jumar#253 D4 — upstream fix tracked in conventions#4; revert to the upstream wording at the first sync after conventions v0.1.1.)*

## Gates (seed: jumar)

- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings` — zero warnings required.
- `cargo fmt --check`

## Conventions (seed: jumar)

- Adding a struct field breaks test helpers using struct literals — the compiler finds them; update helpers in the same commit.
- Thread new state through helper functions as parameters rather than growing implicit context.
