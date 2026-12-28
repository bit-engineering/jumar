# Release

> **Audience:** maintainers performing a release, and agents executing one. (decided in #218)

**Never tag a release before the checklist below is complete.**

## Pipeline

Tagging `v*` triggers `release.yml`: **build** (read-only token) → **gate** (requires green test/audit/e2e check runs from the github-actions app for the tag SHA) → **publish** (the only job holding write tokens). The publish job runs `tests/image-smoke.sh` per native arch (amd64 + arm64) before pushing images — a smoke failure blocks the release. Self-update downloads release binaries + `.sha256` from the same release (signing tracked in #68).

## Checklist (before tagging)

1. **Bump `version` in the root `Cargo.toml`** (the workspace version is the release version). Versioning: pre-1.0 `0.a.b`, `a` = the breaking line.
2. **Bump the client image tag in `examples/compose.yml`** to the new tag and verify the example deployment — a 0.3.x client cannot talk to a 0.4 server (protocol v4 is a flag day, #200); the compose comment alone has been missed before.
3. **Run both e2e suites locally** per [TESTING.md](TESTING.md).
4. **Tag `v*`** and move `main` to the tag commit (`main` moves only at releases).
