---
name: conventions-sync
description: Check this project for upstream conventions updates and adopt them deliberately. Load when the user asks to check or sync conventions, when bit-engineering/conventions has updates, or before adopting any conventions change.
---

# Conventions sync

This project follows bit-engineering/conventions. Upstream changes reach this
project only through deliberate adoption — never automatically.

## Procedure

1. **Run the mechanics** (read-only, from the project root):

   ```bash
   scripts/conventions-sync.sh check
   ```

   It reads the sync line, the version row and the `[sync]` pointers from
   AGENTS.md, diffs the conventions repo since the pinned SHA for exactly
   those paths, and records the upstream SHA it diffed in
   `.git/conventions-sync/diff-head`. It writes per-file 3-way merge
   suggestions under `.git/conventions-sync/suggested/` (base = file@pin,
   ours = local file, theirs = file@upstream; conflict markers where both
   sides changed the same region), flags every locally adapted file even
   when a merge is clean, lists upstream files added/removed under tracked
   paths, and releases in range with breaking classification. It also reads
   `[template]` rows (source → target) and suggests a 3-way merge of the
   template into the target file (base = template@pin), warning when the
   target has diverged too far for a meaningful merge. The suggestions
   themselves are content-agnostic — breaking awareness lives in the report.

2. **Present the report and discuss adoption one item at a time** in plain
   chat. Never apply a patch without an explicit decision. If the report
   shows a breaking release, ask the maintainer before applying anything
   across that boundary.

3. **Post each adoption decision as an issue comment** in this project's repo
   (what was adopted, what was declined and why).

4. **Apply only what was agreed**: review each suggestion under
   `.git/conventions-sync/suggested/` — accept clean merges by copying the
   file into place, hand-merge conflict markers together with the
   maintainer; apply selectively (per file) when only part of the range was
   agreed — the suggestions themselves know nothing about breaking or not.
   Adding a new `[sync]` pointer is an AGENTS.md edit made here in the
   conversation — the script stays read-only on AGENTS.md except the sync
   line. Template suggestions (e.g. into AGENTS.md) require explicit
   maintainer acceptance: review the merged suggestion line by line before
   copying anything into place; on a divergence warning, review manually
   instead of using markers.

5. **Advance the pin** after adopting:

   ```bash
   scripts/conventions-sync.sh advance
   ```

   This defaults to the SHA your last `check` diffed (recorded in
   `diff-head`; the script errors if no check was run) — never the live
   upstream HEAD, so commits that arrived during the discussion stay
   unpinned and resurface in the next check. Pass a sha explicitly only if
   you mean it. This is the script's only write. Commit AGENTS.md together
   with the adopted changes.

6. **Version row:** update `<!-- conventions-version: vX.Y.Z -->` only when
   the maintainer explicitly accepts a new release line (including breaking
   ones) — an agent edit like `[sync]` pointers; the script never edits it.

## Rules

- `[project]` pointers and project files are never touched — by the script or
  during adoption.
- The script never applies suggestions and never edits AGENTS.md except the sync
  line in `advance`.
- Declined changes are intentionally not re-reported automatically; the
  maintainer may periodically ask for a full difference check against the
  project's issue decisions.
- If the pinned SHA is unknown upstream or the report looks wrong, stop and
  ask the maintainer — do not guess.
