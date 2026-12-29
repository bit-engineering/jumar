# jumar — repo notes for coding agents

<!-- conventions-sync: 2c4534558558df15ef84899f07e5d25813b71130 -->
<!-- conventions-version: v0.1.0 -->

Binding: read [docs/CODING-STYLE.md](docs/CODING-STYLE.md) before writing or reviewing code, before committing, before pushing, and before filing or closing issues. Not sure which doc you need? [docs/README.md](docs/README.md) is the router.

workflow: dev-main

Task-triggered pointers (binding — agents don't auto-load pointed-to files):
- Before writing or reviewing Rust code, read [docs/lang/rust.md](docs/lang/rust.md) and follow it.
- Before running any tests, read [docs/TESTING.md](docs/TESTING.md) and follow it.
- Before a release, read [docs/RELEASE.md](docs/RELEASE.md) and follow it.
- Before checking or adopting conventions updates, read [.vibe/skills/conventions-sync/SKILL.md](.vibe/skills/conventions-sync/SKILL.md) and follow it.

## Synced from conventions (diffed by scripts/conventions-sync.sh, patch suggested)

- [sync] docs/CODING-STYLE.md
- [sync] docs/TESTING.md
- [sync] docs/RELEASE.md
- [sync] docs/README.md
- [sync] docs/workflows/dev-main.md
- [sync] docs/lang/rust.md
- [sync] .vibe/skills/
- [sync] scripts/conventions-sync.sh

## Project files (never touched by the sync script)

- [project] docs/PROJECT.md — layout, build & test, CI and gh CLI gotchas
- [project] README.md — project overview, install, configuration
- [project] docs/ARCHITECTURE.md — components and data flow
- [project] docs/PROTOCOL.md — wire protocol v4 specification
- [project] docs/THREAT-MODEL.md — assets, attackers, accepted residuals
- [project] docs/LIMITS.md — limit & knob catalog
- [project] docs/MAIL-SERVER.md — mail server deployment example
- [project] docs/ROADMAP.md — direction and planned slices
- [project] docs/DEPENDENCIES.md — dependency policy
- [project] docs/diagrams/ — architecture diagrams
- [project] tests/e2e/ — e2e suites
