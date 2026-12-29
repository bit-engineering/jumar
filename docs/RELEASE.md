# Release

> **Audience:** maintainers performing a release, and agents executing one. Decisions 1, 4, 6, 7 (log: conventions issue #1).

**Never tag a release before the steps below are complete. `main` only ever moves to a commit that is tagged AND published** — with one narrow exception for docs-only misinformation fixes (last section).

## Steps (feature releases, from `dev`)

1. **Version bump** on `dev` *(if the repo has a version file or CHANGELOG — conventions' version lives in tags only)*. Scheme: see [CODING-STYLE.md](CODING-STYLE.md), "Versioning" — pre-1.0 `0.a.b` with `a` the breaking line; strict semver from 1.0.
2. **Full checks on `dev`:** green CI *if existing*; otherwise the repo's local gates per [TESTING.md](TESTING.md) (conventions: test script + `bash -n`).
3. **Documentation review right before tagging:** read every user-facing doc on `dev` and check every factual claim — config keys, defaults, limits, commands, ports, paths, version numbers — against the code **on the same branch**. Fix misinformation as docs-only commits BEFORE tagging: the tag (and therefore `main`) serves these docs to users.
4. **Tag the `dev` head** (`v*`) and push the tag. CI runs on the tag SHA *if existing*; the release workflow gates (green checks on the tag SHA) → publishes *if the repo publishes artifacts (conventions: nothing to publish)*.
5. **Only after publish is green: fast-forward `main` to the tagged commit** (`git merge --ff-only <tag>`) and push `main`. `main` triggers no workflows — it is a pure pointer to the released state; the identical SHA was already green on `dev` and gate-checked on the tag. If ff is impossible (`main` moved meanwhile): abort, merge `main` into `dev`, re-run the checks, re-tag. Never force-push.

## Bugfix releases

Branch from `main` (the released state), apply the fix, run steps 1–5 on the bugfix branch, then **merge `main` back into `dev`** to propagate the fix — merge, not squash, so the fix keeps identical SHAs on both branches; resolve conflicts in favor of `dev`. See [workflows/dev-main.md](workflows/dev-main.md).

## Exception: docs-only misinformation fixes on `main`

Documentation that misdescribes the RELEASED state is a bug fix, not a feature — anyone reading `main` must not see wrong information about what is released. A **docs-only** commit correcting misinformation about the released state may be committed directly on `main` without a release or tag: it changes no binary, so the tagged release still names exactly what is published. Scope is strict: docs/markdown only. Any code, config or workflow change on `main` still requires the full procedure above.

## Jumar additions

Project-specific release mechanics — local additions per maintainer decision (jumar#253, D1); decisions live in jumar's issues.

### Precondition (verify mechanically before starting)

The release branch **contains current `main`** — branched from main's tip, or main merged in:

```
git merge-base --is-ancestor main <release-branch>
```

For `dev` this holds automatically if every bug-fix release did its propagation merge; the check guards against forgetting.

### Step details

1. **Version bump targets:** root `Cargo.toml` (workspace version = release version) and the client image tag in `examples/compose.yml` — verify the example deployment (a 0.3.x client cannot talk to a 0.4 server, protocol v4 flag day, #200).
2. **Full checks:** green CI **plus both e2e suites locally** per [TESTING.md](TESTING.md).
3. **Documentation review file list:** `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/*.md`, `examples/`, Dockerfile comments.
4. **Publish mechanics:** `ci.yml` runs on the tag SHA; `release.yml` runs **gate** (green test/audit/e2e check runs from the github-actions app for the tag SHA) → **publish** (binaries + `.sha256`, images with `tests/image-smoke.sh` per native arch — a smoke failure blocks the release). Self-update downloads binaries + `.sha256` from the same release (signing tracked in #68).
5. **Main triggers no workflows** (ci.yml/release.yml ignore main pushes) — the ff-only move is safe by construction, not by discipline.

### Manual image publishes (workflow_dispatch)

Docker images for testing are published **only on manual dispatch** — dev pushes publish nothing (CI on branch pushes stays automatic via ci.yml):

- Dispatch the **Release** workflow on any **non-main** branch (Actions UI → Release → Run workflow → pick the branch). Main is refused outright; `:latest` comes from version-tag releases only.
- Images are tagged with the **sanitized branch name** (`feature/foo` → `feature-foo`; docker tags cannot contain `/`), so a feature or bug-fix can be tested on production before merging.
- Manual publishes are **gated like tag releases**: the gate job requires green test/audit/e2e check-runs on the dispatched SHA, and the image smoke test runs before any push. Dispatching a red branch refuses to publish.
- Version-tag releases additionally get **floating semver tags** for automatic updates: `vX.Y` always (patch updates within a non-breaking line), `vX` only from 1.0 on (pre-1.0 the minor line is the breaking line, so no `v0` tag may exist), plus `:latest`.

### Docs-only exception on main — jumar specifics

- After such a commit, **merge `main` back into `dev`** (merge commit; resolve CHANGELOG conflicts in favor of `dev`, which carries the unreleased section) so the precondition check keeps holding.
- The former `:main` Docker image tag is retired; `:latest` (tag publishes only) tracks the released state. First instance of the exception: `f9a1681` (CHANGELOG 0.4.0 header said "unreleased" although v0.4.0 was tagged).
