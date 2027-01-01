# Workflow: dev-main (default)

> **Audience:** everyone committing to a repo that states `workflow: dev-main` in its `AGENTS.md`.

**Development happens directly on `dev`. `main` shows the released state only and moves exclusively at tags (ff-only). `main`, `dev`, tags and release branches are immutable; `issue-*` feature branches are mutable by contract.**

## Local vs published history

- **Local, unpushed commits are free:** rebase, reword, reorder, squash, drop, fix messages. Commit multiple steps as checkpoints and clean up before pushing — `dev`/`main` history is the clean narrative.
- **Commits on `dev`, `main` and release branches must be in a working state** — compilable, gates passing where feasible. Local checkpoints may be broken; before pushing to these branches, squash or reorder so each published commit works (a broken step is never published alone). Verify at least HEAD before pushing; spot-check intermediates in longer series. Feature-branch commits are WIP and exempt until merge (see Branches).
- **`main`, `dev`, tags and release branches are immutable:** no force-push, no rebasing — ever. **`issue-*` feature branches are mutable** (force-push, rebase, reword, squash allowed) by social contract: everyone working on the same issue stays in tight contact about force-pushes; the usual case is one person per issue. Mutable until merged into dev; after the merge the commits live in dev's immutable history.
- **Push conflict:** rebase your unpushed commits onto the latest `origin/dev`, resolve conflicts, clean up again, push (fast-forward).

## Before pushing

**Before every push, review what would be pushed — messages and diff — not just your intent.** Generated content (heredocs, variables) is where errors concentrate: collapsed newlines, escaping issues, files never actually written. The review looks at the artifact:

```bash
git fetch origin
git status --short                                    # nothing forgotten, nothing extra
git log --format='--- %h ---%n%B' origin/<branch>..HEAD    # read EVERY message: subject,
                                                      # blank line before the trailer
                                                      # block, issue ref, typos
git diff origin/<branch>..HEAD                             # read the ACTUAL diff, not --stat:
                                                      # heredoc escaping, backticks,
                                                      # <fill in> placeholders left behind,
                                                      # file contents really written
```

Habits that feed the review: `read_file` after `write_file` for generated content (verify it landed), and never trusting a variable-built commit message without reading the resulting `git log` output.

## Branches

Three branch types. No PR ceremony for normal work — review happens in chat with the maintainer.

**Feature branches `issue-<N>-<slug>`** (from dev) — for issue work that spans sessions. Work that finishes within the session stays on dev directly (push → close; no branch, In progress skipped). Work still unfinished when the session must end — or when it becomes clear mid-session that it will span sessions — moves to a feature branch at that moment:
- Created at the first push, simultaneously with setting the issue status to In progress (status tracks durable work only; local WIP is invisible until pushed).
- Mutable per the contract above; no green-CI / workable-state requirement while WIP — they are the pushed equivalent of local checkpoint commits.
- At merge into dev: cleaned up so every commit is workable (bisect must work on dev history). Preferred sequence: cleanup (rebase/reword/squash) → rebase onto dev tip → ff-merge; merge commit only when ff is impossible.
- Abandoned work: status back to Backlog, branch deleted. Caveat: deleted feature-branch WIP is not recreatable — keep the branch if resurrection is possible.

**Release branches `release-<line>`** (from a release tag) — maintenance of non-current versions (e.g. 1.0.x while dev works toward 2.0):
- Immutable per the rule above. Releases are tagged from the branch.
- After each maintenance release, **merge the branch back into dev**, conflicts resolved in favor of dev (dev works on the next version).
- Deleted at support end; recreatable from the line's tags at any time.

**Bugfix branches from `main`** (current released state):
1. Branch from `main`, apply the fix.
2. Run the full release procedure on the bugfix branch: version bump → checks → tag → publish → ff `main` to the tag (see [../RELEASE.md](../RELEASE.md)).
3. **Merge `main` back into `dev`** to propagate the fix — merge, not squash, so the fix keeps identical SHAs on both branches. Resolve conflicts in favor of `dev`.

## Versioning

See [../CODING-STYLE.md](../CODING-STYLE.md), "Versioning": pre-1.0 `0.a.b` with `a` the breaking line; strict semver from 1.0.
