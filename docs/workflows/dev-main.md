# Workflow: dev-main (default)

> **Audience:** everyone committing to a repo that states `workflow: dev-main` in its `AGENTS.md`. Decisions 1, 4, 6 (log: conventions issue #1).

**Development happens directly on `dev`. `main` shows the released state only and moves exclusively at tags (ff-only). Published history is immutable.**

## Local vs published history

- **Local, unpushed commits are free:** rebase, reword, reorder, squash, drop, fix messages. Commit multiple steps as checkpoints and clean up before pushing — published history is the clean narrative.
- **Every published commit should be in a working state** — compilable, gates passing where feasible. Local checkpoints may be broken; before pushing, squash or reorder so each published commit works (a broken step is never published alone). Verify at least HEAD before pushing; spot-check intermediates in longer series.
- **Published history is immutable:** no force-push, no rebasing published commits — ever.
- *Exception:* self-owned **private** forks used purely as off-disk backup for longer work may be force-pushed. Once anyone else pulls from a fork, it counts as published and the rule applies there too.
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

## Bugfixing the released state — branches are the exception

Branches are created from `main` **only** for bugfixing the released state:

1. Branch from `main`, apply the fix.
2. Run the full release procedure on the bugfix branch: version bump → checks → tag → publish → ff `main` to the tag (see [../RELEASE.md](../RELEASE.md)).
3. **Merge `main` back into `dev`** to propagate the fix — merge, not squash, so the fix keeps identical SHAs on both branches. Resolve conflicts in favor of `dev` (dev works on the next version).

Optional: long-work backup branches (next day / other PC / other developer), merged back to `dev` without ceremony. No PR ceremony for normal work — review happens in chat with the maintainer.

## Versioning

See [../CODING-STYLE.md](../CODING-STYLE.md), "Versioning": pre-1.0 `0.a.b` with `a` the breaking line; strict semver from 1.0.
