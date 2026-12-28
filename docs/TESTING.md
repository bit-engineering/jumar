# Testing

> **Audience:** anyone running tests — humans and coding agents. (decided in #218)

**Never run the two e2e suites concurrently; `docker compose down` between runs.**

## Unit tests & gates

- `cargo test --workspace` — all unit tests.
- `cargo clippy --workspace --all-targets -- -D warnings` — zero warnings required.
- `cargo fmt --check` — formatting gate (apply formatting per [CODING-STYLE.md](CODING-STYLE.md), "Formatting").

Run all three before every push.

## E2E suites (Docker)

- `tests/e2e/run.sh` — main suite (57 tests): protocol v4, arbitration, resource bounds, PROXY protocol, routing.
- `tests/e2e/run-limits.sh` — edge-limits suite (15 tests): slowloris, handshake/connection rate limits, stream budgets, auth throttling.

**Procedure:** from `tests/e2e`: `./run.sh`, then `docker compose down`, then `./run-limits.sh`, then `docker compose down`. CI runs both sequentially (since #160).

**Run both locally after behavior-changing fix batches**, especially when touching limits, permits or deadlines.

## Gotchas

- Detached start from `tests/e2e`: `setsid nohup sh run.sh > /tmp/e2e-run.log 2>&1 < /dev/null & disown` (likewise `run-limits.sh > /tmp/e2e-limits.log`). Logs: `/tmp/e2e-run.log`, `/tmp/e2e-limits.log`.
- Docker rewrites visitor source IPs to the bridge gateway on published ports — per-IP tests must account for this.
- Stray containers after a run: the remedy is `docker compose down` in `tests/e2e`, not `kill`.
