# Documentation index

> **Audience:** everyone — start here to find the right document. (decided in #218)

| I want to… | Read |
|---|---|
| Run jumar as an operator | [../README.md](../README.md) → [MAIL-SERVER.md](MAIL-SERVER.md) (mail example) → [THREAT-MODEL.md](THREAT-MODEL.md) (accepted residuals) |
| Debug the wire protocol | [PROTOCOL.md](PROTOCOL.md) |
| Develop or refactor the code | [ARCHITECTURE.md](ARCHITECTURE.md) → [CODING-STYLE.md](CODING-STYLE.md) → [PROTOCOL.md](PROTOCOL.md) → [DEPENDENCIES.md](DEPENDENCIES.md) → `diagrams/` |
| Test the code | [TESTING.md](TESTING.md) |
| Release / maintain | [RELEASE.md](RELEASE.md) → [DEPENDENCIES.md](DEPENDENCIES.md) |
| Understand the threat model | [THREAT-MODEL.md](THREAT-MODEL.md) → [LIMITS.md](LIMITS.md) (knob catalog) |

Every document carries an **audience header line** at the top. The organization rules (flat files, size limit, splitting, living document) are defined in [CODING-STYLE.md](CODING-STYLE.md), "Documentation rules".

## All documents

- [../README.md](../README.md) — project overview, install, configuration (operators)
- [ARCHITECTURE.md](ARCHITECTURE.md) — components and data flow (developers)
- [CODING-STYLE.md](CODING-STYLE.md) — binding rules & conventions (everyone writing code)
- [DEPENDENCIES.md](DEPENDENCIES.md) — dependency policy (maintainers)
- [MAIL-SERVER.md](MAIL-SERVER.md) — mail server deployment example (operators)
- [PROTOCOL.md](PROTOCOL.md) — wire protocol specification (developers, debugging operators)
- [RELEASE.md](RELEASE.md) — release pipeline & checklist (maintainers)
- [ROADMAP.md](ROADMAP.md) — direction and planned slices (everyone)
- [TESTING.md](TESTING.md) — test suites & rules (everyone running tests)
- [THREAT-MODEL.md](THREAT-MODEL.md) — assets, attackers, accepted residuals (operators & developers)
- [LIMITS.md](LIMITS.md) — limit & knob catalog (operators tuning capacity)
- `diagrams/` — architecture diagrams (source: `diagrams.json` + `generate.py`)
