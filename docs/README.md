# Documentation index

> **Audience:** everyone — start here to find the right document.

| I want to… | Read |
|---|---|
| Run jumar as an operator | [../README.md](../README.md) → [MAIL-SERVER.md](MAIL-SERVER.md) (mail example) → [THREAT-MODEL.md](THREAT-MODEL.md) (accepted residuals) |
| Install jumar (full variants) | [INSTALL.md](INSTALL.md) — real certificates, Docker server, migration, updates |
| Harden a production deployment | [HARDENING.md](HARDENING.md) — firewall, systemd, Docker, config, operational layers |
| Debug the wire protocol | [PROTOCOL.md](PROTOCOL.md) |
| Develop or refactor the code | [PROJECT.md](PROJECT.md) → [ARCHITECTURE.md](ARCHITECTURE.md) → [CODING-STYLE.md](CODING-STYLE.md) → [lang/rust.md](lang/rust.md) → [PROTOCOL.md](PROTOCOL.md) → [DEPENDENCIES.md](DEPENDENCIES.md) → `diagrams/` |
| Commit, branch, or bugfix the released state | [workflows/dev-main.md](workflows/dev-main.md) |
| Version and release | [CODING-STYLE.md](CODING-STYLE.md) "Versioning" → [RELEASE.md](RELEASE.md) → [DEPENDENCIES.md](DEPENDENCIES.md) |
| Test the code | [TESTING.md](TESTING.md) |
| Check this project for conventions updates | `scripts/conventions-sync.sh check` + [.vibe/skills/conventions-sync/SKILL.md](../.vibe/skills/conventions-sync/SKILL.md) |
| Understand why a rule exists | the issue trackers — jumar issues (project rules), conventions issues (org-wide rules) |

Every document carries an **audience header line** at the top. The organization rules (flat files, size limit, no file moves, living document) are defined in [CODING-STYLE.md](CODING-STYLE.md), "Documentation rules".

## All documents

- [../README.md](../README.md) — project overview, minimal quickstart, configuration (operators)
- [INSTALL.md](INSTALL.md) — full install variants (operators)
- [HARDENING.md](HARDENING.md) — deploy-time hardening layers (operators)
- [PROJECT.md](PROJECT.md) — layout, build & test, CI and gh CLI gotchas (coding agents)
- [ARCHITECTURE.md](ARCHITECTURE.md) — components and data flow (developers)
- [CODING-STYLE.md](CODING-STYLE.md) — binding rules & conventions, synced from conventions + jumar additions (everyone writing code)
- [lang/rust.md](lang/rust.md) — Rust style, synced from conventions (everyone writing Rust)
- [workflows/dev-main.md](workflows/dev-main.md) — branching workflow, synced from conventions (everyone committing)
- [DEPENDENCIES.md](DEPENDENCIES.md) — dependency policy (maintainers)
- [MAIL-SERVER.md](MAIL-SERVER.md) — mail server deployment example (operators)
- [PROTOCOL.md](PROTOCOL.md) — wire protocol specification (developers, debugging operators)
- [RELEASE.md](RELEASE.md) — release pipeline & checklist, synced from conventions + jumar additions (maintainers)
- [ROADMAP.md](ROADMAP.md) — direction and planned slices (everyone)
- [TESTING.md](TESTING.md) — test suites & rules, synced from conventions + jumar gates (everyone running tests)
- [THREAT-MODEL.md](THREAT-MODEL.md) — assets, attackers, accepted residuals (operators & developers)
- [LIMITS.md](LIMITS.md) — limit & knob catalog (operators tuning capacity)
- `diagrams/` — architecture diagrams (source: `diagrams.json` + `generate.py`)
