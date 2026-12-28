# Dependency policy

> **Audience:** maintainers and developers (dependency policy).

- **Newest stable, always.** Dependencies are kept at the newest stable release of a crate. We do not pin to old versions to avoid adaptation work — the code is adapted instead, while it is still small.
- **Temporary pins only for known regressions.** A version may only be pinned temporarily (with a `TODO` and a removal date) when the newest stable release contains a known regression that affects us.
- **Security advisories move forward, never backward.** Advisories are always resolved by moving forward to a fixed release, never by staying on an old one.
- **Automation.** Dependency updates are surfaced automatically via [Dependabot](../.github/dependabot.yml) and audited in CI with `cargo audit` (see the CI workflow in `../.github/workflows/`).
