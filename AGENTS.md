# jumar — repo notes for coding agents

**Binding: read [docs/CODING-STYLE.md](docs/CODING-STYLE.md) before writing or reviewing code, before committing, and before filing or closing issues — all rules and conventions live there. Not sure which doc you need? [docs/README.md](docs/README.md) is the router.**

## Layout

- Rust 2021 workspace: `crates/common` (wire protocol v4, config, logging, self-update, pipe), `crates/server` (edge), `crates/client` (tunnel client). Protocol v4 = yamux + hand-written protobuf structs (no protoc at build time; `crates/common/proto/*.proto` is the reference). Deep dive: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Build & test

- `cargo build --workspace` · `cargo test --workspace` · `cargo clippy --workspace --all-targets` (CI runs clippy with `-D warnings` — zero warnings required).
- Formatting rules: [docs/CODING-STYLE.md](docs/CODING-STYLE.md), "Formatting" — binding.
- **Before running any tests, read [docs/TESTING.md](docs/TESTING.md) and follow it** (unit gates, e2e procedure, hard rules).

## CI (GitHub Actions)

- Workflows: `ci.yml` (test/audit/e2e/build), `release.yml` (build/gate/publish). **Before a release, read [docs/RELEASE.md](docs/RELEASE.md) and follow it.**
- Judge CI by JOB-LEVEL conclusions, not workflow status: `gh api repos/bit-engineering/jumar/commits/<sha>/check-runs?per_page=100` (jq is NOT installed — use python3).
- GitHub skips dependents of SKIPPED jobs unless `if: always() && needs.X.result == ...` — a green-looking workflow can hide a non-publishing job.

## gh CLI gotchas (verified the hard way)

- Post issue bodies/comments with `gh api ... -F body=@file` — `-f body=@file` posts the LITERAL string "@file". Always re-read the stored body/comment afterwards to verify.
- `gh issue view` is unreliable here — use `gh api repos/bit-engineering/jumar/issues/<N>`.
- Close an issue: POST a comment naming the commit hash (`-F body=@file`), then `gh api -X PATCH repos/bit-engineering/jumar/issues/<N> -f state=closed`, then verify state via GET. (The close *discipline* — when closing is allowed — is in CODING-STYLE.md, "Issues & workflow".)
- Issue and PR numbers share one space (dependabot PRs included) — check the newest number before filing.
- Milestone numbers: look up via `gh api repos/bit-engineering/jumar/milestones`.
- Merging: strategy rules in [docs/CODING-STYLE.md](docs/CODING-STYLE.md), "Branches" (merge commit by default, FF when merging locally, never rebase/force-push main or dev, no squash — decided in #219). Command: `gh pr merge <N> --merge`.
