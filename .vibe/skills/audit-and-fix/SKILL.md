---
name: audit-and-fix
description: Run the full audit-and-fix cycle for a codebase: deep security audit, file findings as issues, settle design decisions with the user one by one, implement fixes with tests, push, close issues after CI is green. Load ONLY when the user explicitly asks to run this cycle or invokes /audit-and-fix — never for casual mentions of security, bugs, or reviews, and always confirm scope with the user before starting anything heavy.
---

# Audit-and-fix cycle

A portable workflow: deep security audit → issues → decisions → fixes → verified closes.
Examples below ("server", "client") are illustrations, not requirements — adapt to the project.

## 0. Confirm and scope (always first)
- Confirm with the user before starting anything heavy. Casual mentions of security or bugs must NOT trigger a run.
- Agree scope: which code/diff, which branch. Work on the development branch (e.g. `dev`); keep release branches frozen unless told otherwise.
- Check CI state at the start — job-level conclusions, not just workflow status (skipped jobs can hide failures).
- Ask whether the user wants external reviews (another AI CLI, a colleague) **via the `ask_user_question` dialog, not plain chat** — a chat question is easy to miss (it was missed in a real run). Put "Yes, I'll start one now" first with `recommended: true` so Enter selects it. If yes, they start it now so it runs in parallel with your own audit; you collect the results in step 2.
- If yes, immediately hand the user a ready-to-paste **external review prompt** in chat so they can start it in parallel. It MUST include the **repo URL**, branch + commit hash, the review scope, the focus areas / attacker models, and output requirements. Template: `Review <repo-url> at branch <branch> (commit <sha>): <scope>. Focus on <areas>. For every finding give file:line + verbatim snippet, a severity rating, and a concrete fix proposal. Read-only: do not modify files, do not file issues, do not push.`
- Read the repo's AGENTS.md (and any repo notes it points to) and apply its conventions and tooling gotchas throughout.

## 1. Deep audit
- Fresh/changed code first (highest risk), then regression-hunt cross-cutting flows: resource/permit/semaphore lifecycles traced end-to-end on every exit path, lock ordering, deadlines/timers, reload/watchers.
- Attacker models, adapted to the project: unauthenticated user, authenticated malicious client, compromised server, network MITM, local unprivileged user.
- Pattern scans: unwrap/expect/panic in non-test code, integer arithmetic and casts, unbounded growth (maps/queues/buffers), length checks before allocation, parsing edge cases.
- Breadth via parallel read-only subagents per area (e.g. "server", "client", "shared code", "regression hunt"); depth via personal deep dives on the riskiest code.
- Keep findings in a notes file so they survive context compaction.
- Every candidate finding needs code proof (file:line + verbatim snippet). Mark speculation clearly. Dedupe across reviewers.

## 2. External review (if the user wanted it)
- Ask for the external results after your own analysis, and note which repo URL / branch / commit the external reviewer used so results are comparable. Cross-check critically: external reviews catch real gaps AND make errors — never adopt blindly, and correct wrong candidates openly (yours and theirs) before filing.

## 3. File issues
- **Checkpoint dialog before filing:** present the deduped findings (severity + one-line summary each, and which need design decisions) and ask via `ask_user_question` whether to file them as issues. Put "Yes, file them" first with `recommended: true` so Enter continues; offer "Hold — discuss first" as the alternative. Do not file until the user confirms.
- One issue per finding. Check the next free number first (bots and PRs share the number space). Assign the milestone per project convention.
- **Labeling & fields scheme for audit issues** (keeps audit tickets visually distinct from ordinary work — a wall of "security"-labeled tickets reads as alarming to outsiders):
  - Category label: exactly `audit` (create it if missing). REPLACE any other category labels (security/bug/documentation/…) on audit tickets; non-audit issues keep their labels.
  - Native **Priority** field (if the repo has the new Issues fields): set from the finding's severity (High/Medium/Low). Severity itself stays documented as a structured `Severity: X` line in the body — no separate severity field or label (bureaucracy; note severity ≠ priority conceptually — Schweregrad vs. Dringlichkeit — but for pre-release audit findings they coincide).
  - Native **Effort** field: set at filing time when the fix approach is already clear (pure fixes); when a design decision is pending, leave Effort unset and fill it after the decision (step 4) — the effort depends on the chosen option.
  - Field mechanics are repo-specific: list fields/option IDs via GraphQL `repository { issueFields { ... } }`, set values via the `setIssueFieldValue` mutation, read back via `issue { issueFieldValues { ... } }`. Labels via the REST API. If the repo has no native fields, skip them — do not invent label substitutes unless the maintainer asks. Verify every write via GET.
- Body: severity (structured `Severity: X` line), evidence (file:line + snippet), attack scenario with preconditions, verification status, fix options / open decisions.
- Verify every write: re-read the stored body and comments via the API — write tools can silently mangle content (e.g. literal-string vs file-content flags). Repo-specific API quirks live in AGENTS.md.

## 4. Decisions — one at a time, plain chat, no dialogs
- The checkpoint dialogs in steps 3 and 5 are separate from decisions: the decisions themselves always stay in plain chat.
- Before the first decision, enumerate the findings that need one and tell the user the total: "N findings need a decision".
- Label every decision message with its position: **"Decision <n> of <total>"** (e.g. "Decision 3 of 8 — #N: reload knobs"), so the user always knows where they are in the sequence and how many remain.
- Keep the decided/pending list in the notes file so the count survives context compaction; after each answer, update it before presenting the next decision.
- For each finding needing a design decision: present the options labeled **A, B, C, …**, each on its own line (one option per row, never run together), ONE per message, then state exactly one recommendation in a separate line ('My recommendation: X'), and wait for the user's answer — a single letter suffices, no retyping.
- Immediately after the user decides, post the decision as a comment on the issue. Issues are the durable record, chats are not.
- When a decision is posted on an issue, also add the `decision` label to it (create it if missing) and set the **Effort** field if it was left unset at filing — the effort depends on the chosen option.

## 5. Implement, one fix at a time
- **Checkpoint dialog before implementing:** once every decision is posted as an issue comment, ask via `ask_user_question` whether to start implementing. Put "Yes, start implementing" first with `recommended: true` so Enter continues; offer "Hold" as the alternative. Do not write code until the user confirms.
- Small commit per fix, with unit tests including a regression test for the bug.
- Formatting check before every push (project formatter; check build warnings too — CI may run clippy -D warnings).
- Push, then DO NOT block on CI: pipeline — start the next fix while the previous CI runs.
- Run the project's local e2e/integration suites ONCE after the complete fix batch (never concurrently if they share infrastructure).

## 6. Close discipline
- Close an issue only after its commit is pushed AND CI is green on that head.
- Comment naming the commit hash(es), then close, then verify state=closed via the API. Batch closes are fine while other fixes are in flight.

## Principles
- Never adopt external review input blindly; cross-check it.
- Never claim a check ran when it did not; report failures and unverified work accurately.
- Respect explicit user constraints ("no writes", "plan only", "don't touch X").
- Definition of done: all findings filed, decisions posted as comments, fixes pushed, CI green, local e2e green, every issue closed and verified.
