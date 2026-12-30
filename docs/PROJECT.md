# Project notes — jumar

> **Audience:** coding agents working in this repo (humans welcome). Operational content only — rules live in [CODING-STYLE.md](CODING-STYLE.md), task docs via the [router](README.md). Reached via the project pointer in `AGENTS.md`.

## Layout

- Rust 2021 workspace: `crates/common` (wire protocol v4, control channel + state machine, shared model, logging, self-update, pipe, startup), `crates/server` (edge: accept, admission, arbitration, control driver, TLS), `crates/client` (tunnel client: connection, handshake, reload, backend). Protocol v4 = yamux + hand-written protobuf structs (no protoc at build time; `crates/common/proto/*.proto` is the reference). Deep dive: [ARCHITECTURE.md](ARCHITECTURE.md).

## Build & test

- Commands and gates: [TESTING.md](TESTING.md) — binding, read it before running anything.
- Fuzz tests (#217) are time-seeded; the seed prints at test start and in CI logs. Reproduce a run: `JUMAR_FUZZ_SEED=<seed> cargo test fuzz -- --nocapture`.
- Formatting: [lang/rust.md](lang/rust.md).

## CI (GitHub Actions)

- Workflows: `ci.yml` (test/audit/e2e/build), `release.yml` (gate/publish). **Before a release, read [RELEASE.md](RELEASE.md) and follow it.**
- Judge CI by JOB-LEVEL conclusions, not workflow status: `gh api repos/bit-engineering/jumar/commits/<sha>/check-runs?per_page=100` (jq is NOT installed — use python3).
- GitHub skips dependents of SKIPPED jobs unless `if: always() && needs.X.result == ...` — a green-looking workflow can hide a non-publishing job.

## gh CLI gotchas (verified the hard way)

- Post issue bodies/comments with `gh api ... -F body=@file` — `-f body=@file` posts the LITERAL string "@file". Always re-read the stored body/comment afterwards to verify.
- `gh issue view` is unreliable here — use `gh api repos/bit-engineering/jumar/issues/<N>`.
- Close an issue: POST a comment naming the commit hash (`-F body=@file`), then `gh api -X PATCH repos/bit-engineering/jumar/issues/<N> -f state=closed`, then verify state via GET. (The close *discipline* — when closing is allowed — is in CODING-STYLE.md, "Issues & workflow".)
- Issue and PR numbers share one space (dependabot PRs included) — check the newest number before filing.
- Milestone numbers: look up via `gh api repos/bit-engineering/jumar/milestones`.
- Merging: strategy rules in [CODING-STYLE.md](CODING-STYLE.md), "Jumar additions" (merge commit default, FF when merging locally, no squash). Command: `gh pr merge <N> --merge`.
