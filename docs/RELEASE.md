# Release

> **Audience:** maintainers performing a release, and agents executing one. Unified procedure decided in #219 (doc restructure: #218).

**Never tag a release before the steps below are complete. `main` only ever moves to a commit that is tagged AND published** — with one narrow exception for docs-only misinformation fixes, see the last section.

## One procedure for every release

Feature releases (release branch = `dev`) and bug-fix releases (release branch = a bug-fix branch from `main`) follow the **same steps in the same order**. Only the cleanup afterwards differs.

### Precondition

The release branch **contains current `main`** — branched from main's tip, or main merged in. Verify mechanically:

```
git merge-base --is-ancestor main <release-branch>
```

For `dev` this holds automatically if every bug-fix release did its propagation merge (see cleanup); the check guards against forgetting.

### Steps (identical for both release types)

1. **Version bump** on the release branch: root `Cargo.toml` (workspace version = release version; pre-1.0 `0.a.b`, `a` = breaking line, patch bump for bug-fixes) and the client image tag in `examples/compose.yml` — verify the example deployment (a 0.3.x client cannot talk to a 0.4 server, protocol v4 flag day, #200).
2. **Full checks on the release branch:** green CI + both e2e suites locally per [TESTING.md](TESTING.md).
3. **Documentation review (docs vs code) — right before tagging:** read every user-facing doc on the release branch (`README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/*.md`, `examples/`, Dockerfile comments) and check every factual claim — config keys, defaults, limits, timeouts, commands, ports, paths, version numbers — against the code **on the same branch**. Fix any misinformation as docs-only commits on the release branch BEFORE tagging: the tag (and therefore `main`) serves these docs to users, so it must name a state whose docs are accurate. (The 0.4.0 CHANGELOG header fix showed how stale docs slip through when this step is skipped.)
4. **Tag the release branch head** (`v*`) and push the tag. `ci.yml` runs on the tag SHA; `release.yml` runs **gate** (green test/audit/e2e check runs from the github-actions app for the tag SHA) → **publish** (binaries + `.sha256`, images with `tests/image-smoke.sh` per native arch — a smoke failure blocks the release). Self-update downloads binaries + `.sha256` from the same release (signing tracked in #68).
5. **Only after publish is green: fast-forward `main` to the tagged commit** (`git merge --ff-only <tag>`) and push main. Main triggers **no workflows** — it is a pure pointer to the released state; the identical SHA was already CI-green on the release branch and gate-checked on the tag (ci.yml/release.yml ignore main pushes). If FF is impossible (main moved meanwhile): abort, merge main into the release branch, re-run the checks, re-tag. Never force-push.

### Cleanup (the only difference between release types)

- **Bug-fix release:** delete the bug-fix branch; merge `main` into `dev` to propagate the fix (resolve version-file conflicts in favor of `dev` — dev works on the next version).
- **Feature release:** nothing — `dev` was the source; main now equals the tagged dev head.

## Why this order

- The tag always names exactly what main serves (main moves ff-only to the tag).
- Main never moves to an unpublished or unverified state: anything failing before step 5 leaves main untouched — delete the tag, fix, retry.
- No rebase, no force-push anywhere. Merge strategy: see [CODING-STYLE.md](CODING-STYLE.md), "Branches".

## Manual image publishes (workflow_dispatch)

Docker images for testing are published **only on manual dispatch** —
dev pushes no longer publish anything (decided post-#219; CI on branch
pushes stays automatic via ci.yml):

- Dispatch the **Release** workflow on any **non-main** branch (Actions
  UI → Release → Run workflow → pick the branch). Main is refused
  outright; `:latest` comes from version-tag releases only.
- The images are tagged with the **sanitized branch name**
  (`feature/foo` → `feature-foo`; docker tags cannot contain `/`), so a
  feature or bug-fix can be tested on production before merging.
- Manual publishes are **gated like tag releases**: the gate job
  requires green test/audit/e2e check-runs on the dispatched SHA, and
  the image smoke test runs before any push. Dispatching a red branch
  refuses to publish.
- Version-tag releases additionally get **floating semver tags** for
  automatic updates: `vX.Y` always (patch updates within a
  non-breaking line), `vX` only from 1.0 on (pre-1.0 the minor line is
  the breaking line, so no `v0` tag may exist), plus `:latest`.

## Exception: docs-only misinformation fixes on main (decided post-#219)

**Documentation that misdescribes the RELEASED state is a bug fix, not a
feature** — anyone reading `main` (the GitHub front page, the README, the
CHANGELOG) must not see wrong information about what is released. Therefore:

- A **docs-only** commit that corrects misinformation about the released
  state (wrong CHANGELOG headers, stale README/doc statements about
  released behavior) **may be committed directly on `main` without a
  release or tag** — it changes no binary, so the tagged release still
  names exactly what is published. First instance: `f9a1681` (CHANGELOG
  0.4.0 header said "unreleased" although v0.4.0 was tagged).
- Scope is strict: **docs/markdown only**. Any code, config, workflow or
  binary-affecting change on `main` still requires the full release
  procedure above (bug-fix branch from main → checks → tag → publish →
  ff-only main move).
- **Main triggers no workflows at all** (ci.yml and release.yml ignore
  main pushes, decided together with this exception): a docs-only main
  commit builds and publishes nothing — the exception is safe by
  construction, not by discipline. The former `:main` Docker image tag
  is retired; `:latest` (tag publishes only) tracks the released state.
- After such a commit, **merge `main` back into `dev`** (merge commit;
  resolve CHANGELOG conflicts in favor of `dev`, which carries the
  unreleased section) so the precondition check keeps holding.
- The tag still names the binary; `main` may additionally carry
docs-only commits on top of it.
