# Testing

> **Audience:** anyone running tests — humans and coding agents. Gate commands are filled in per repo during setup (this repo: jumar, see jumar#253).

**Run all gates before every push.**

## Gates

- Unit tests: `cargo test --workspace`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings` — zero warnings required
- Format check: `cargo fmt --check` (apply formatting per [lang/rust.md](lang/rust.md))
- Integration / e2e suites: `tests/e2e/run.sh` then `tests/e2e/run-limits.sh` — **never run the two suites concurrently** (shared ports, docker networks)

## This repo (jumar)

- `tests/e2e/run.sh` — main suite (53 tests): protocol v4, arbitration, resource bounds, PROXY protocol, routing.
- `tests/e2e/run-limits.sh` — edge-limits suite (17 tests): slowloris, handshake/connection rate limits, stream budgets, auth throttling.

Both suites were trimmed to unique integration value in #250 (duplicated
phases moved to fast tests with injected time; see the #250 comments in
the scripts for the per-phase fast-coverage citations).

**Procedure:** from `tests/e2e`: `./run.sh`, then `./run-limits.sh`. Since #237 both
scripts clean up after themselves (named compose projects `jumar-e2e-main` /
`jumar-e2e-limits`, EXIT traps, temp-copy client config) — no manual
`docker compose down` needed between or after runs. CI runs both sequentially
(since #160) with a job-level `timeout-minutes` backstop (#237).

**Run both locally after behavior-changing fix batches**, especially when touching limits, permits or deadlines.

### Gotchas

- Detached start from `tests/e2e`: `setsid nohup sh run.sh > /tmp/e2e-run.log 2>&1 < /dev/null & disown` (likewise `run-limits.sh > /tmp/e2e-limits.log`). Logs: `/tmp/e2e-run.log`, `/tmp/e2e-limits.log`.
- Docker rewrites visitor source IPs to the bridge gateway on published ports — per-IP tests must account for this.
- Stray containers after a run (should not happen since #237's traps): the
  remedy is `docker compose -p jumar-e2e-main down` resp.
  `docker compose -p jumar-e2e-limits -f docker-compose.limits.yml down` in
  `tests/e2e`, not `kill`. Legacy default-project leftovers (`e2e-*` names)
  from pre-#237 runs: `docker compose -p e2e -f docker-compose.limits.yml down`.
