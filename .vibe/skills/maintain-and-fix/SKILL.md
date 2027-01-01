---
name: maintain-and-fix
description: Run the full maintain-and-fix cycle for a codebase: deep maintainability/code-quality analysis (complexity, hidden state, duplication, god-modules, error handling, test architecture), file findings as issues, settle design decisions with the user one by one, implement simplifications with tests, push, close issues after CI is green. Load ONLY when the user explicitly asks to run this cycle or invokes /maintain-and-fix — never for casual mentions of refactoring, cleanup, complexity, or code quality, and always confirm scope with the user before starting anything heavy.
---

# Maintain-and-fix cycle

A portable workflow: deep maintainability analysis → issues → decisions → simplifications → verified closes. The sibling of `audit-and-fix` (which targets security); this one targets complexity, readability and ease of change. Examples below ("server", "client") are illustrations, not requirements — adapt to the project.

## 0. Confirm and scope (always first)
- Confirm with the user before starting anything heavy. Casual mentions of refactoring, cleanup or complexity must NOT trigger a run.
- Agree scope: which code/diff, which branch. Work on the development branch (e.g. `dev`); keep release branches frozen unless told otherwise.
- Check CI state at the start — job-level conclusions, not just workflow status (skipped jobs can hide failures).
- Ask whether the user wants external reviews (another AI CLI, a colleague) **via the `ask_user_question` dialog, not plain chat** — a chat question is easy to miss (it was missed in a real run). Put "Yes, I'll start one now" first with `recommended: true` so Enter selects it. If yes, they start it now so it runs in parallel with your own analysis; you collect the results in step 2.
- If yes, immediately hand the user a ready-to-paste **external review prompt** in chat so they can start it in parallel. It MUST include the **repo URL**, branch + commit hash, the review scope, the maintainability focus areas, and output requirements. Template: `Review <repo-url> at branch <branch> (commit <sha>): <scope>. Focus on maintainability: complexity, hidden state, duplication, god-modules, error handling, test architecture. For every finding give file:line + verbatim snippet, a maintainability impact rating (high/medium/low), a concrete simplification proposal, and an effort estimate (S/M/L). Also list what you checked and found clean. Read-only: do not modify files, do not file issues, do not push.`
- Read the repo's AGENTS.md (and any repo notes it points to) and apply its conventions and tooling gotchas throughout.

## 1. Deep maintainability analysis
- **Lenses** (assign one per parallel read-only subagent, plus your own deep dive on the worst area):
  - God-modules / file size — but **count production lines excluding `#[cfg(test)]` modules before proposing splits** (test-heavy files look bigger than they are; one real run found 63% of a "896-line" file was tests).
  - Hidden or implicit state machines — state encoded in field combinations (`Option` pairs, booleans + generations) instead of types. Proposal direction: make the documented invariant unrepresentable to violate (enum state, typestate budgets, channel-specific message types).
  - Resource/permit/semaphore lifecycles spread across files — one place per lifecycle, transitions enforced by types, RAII guards kept.
  - Duplication across transports, roles or binaries (client vs server, sni vs passthrough) — extract shared helpers without forcing uniform behavior where difference is intentional.
  - Error channels that erase causes (`bool`, `Option`, preformatted `String`) — typed per-layer errors; retry semantics mapped in one place.
  - Unsupervised spawned tasks (discarded `JoinHandle`s, silent watcher death) — supervise, restart, or terminate loudly.
  - Config knob sprawl — which knobs could be derived from base expectations instead of explicit.
  - Changelog-style comments (`#nnn` issue references narrating history) — code should state the invariant; history belongs in commit messages and docs.
  - Test architecture — invariant-named vs issue-regression-named tests; tests coupled to implementation details (refactoring-hostile) vs behavior (refactoring-safe); characterization tests before behavior-preserving moves.
  - Paradigm fit — does the current paradigm (sans-I/O machines, actors, task-per-stream) still fit, or has it accreted special cases? **Do not propose wholesale paradigm rewrites without an explicit user decision**; the usual win is smaller modules plus types that enforce existing invariants.
- Every candidate finding needs code proof (file:line + verbatim snippet), an impact rating (high/medium/low **maintainability** impact), a concrete simplification proposal, and an effort estimate (S <100 lines / M 100–500 / L >500 changed lines). Mark speculation clearly. Dedupe across reviewers.
- **Every analysis must also produce a "checked CLEAN — do not touch" list** (what was inspected and found fine, with evidence). This prevents over-refactoring and protects working mechanisms (e.g. correct permit-swap ordering, deliberate channel bounds, intentional behavior differences between transports).
- Keep findings in a notes file so they survive context compaction.
- Breadth via parallel read-only subagents per lens; depth via personal deep dives on the riskiest code.

## 2. External review (if the user wanted it)
- Ask for the external results after your own analysis, and note which repo URL / branch / commit the external reviewer used so results are comparable. Cross-check critically: external reviews catch real gaps AND make errors — never adopt blindly, and correct wrong candidates openly (yours and theirs) before filing.

## 3. File issues
- **Checkpoint dialog before filing:** present the deduped findings (impact + one-line summary each, and which need design decisions) and ask via `ask_user_question` whether to file them as issues. Put "Yes, file them" first with `recommended: true` so Enter continues; offer "Hold — discuss first" as the alternative. Do not file until the user confirms.
- One issue per finding. Check the next free number first (bots and PRs share the number space). Assign the milestone per project convention.
- **Labeling & fields scheme** (adapt to project conventions; example for a repo with native issue fields):
  - Category label: exactly `refactoring` (create it if missing) — keeps maintainability tickets visually distinct from security `audit` tickets and ordinary bugs. REPLACE other category labels on these tickets; non-refactoring issues keep their labels.
  - Native **Priority** field (if the repo has issue fields): set from the finding's impact (High/Medium/Low). Impact stays documented as a structured `Impact: X` line in the body.
  - Native **Effort** field: set at filing time when the fix approach is clear (pure mechanical moves); when a design decision is pending, leave Effort unset and fill it after the decision (step 4).
  - Field mechanics are repo-specific: list fields/option IDs via GraphQL, set values via the field-value mutation, read back via the issue query. Labels via the REST API. If the repo has no native fields, skip them — do not invent label substitutes unless the maintainer asks. Verify every write via GET.
- Body: impact (structured `Impact: X` line), evidence (file:line + snippet), why it hurts maintainability, the concrete proposal, effort estimate, verification status, open decisions.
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
- Small commit per fix. **Behavior-preserving refactors (pure moves/splits): pin current behavior with characterization tests FIRST, keep the move mechanical, and verify zero behavior change afterwards** (diff review + full test suite green). Logic-changing simplifications get unit tests including a regression test for the hazard removed.
- Formatting check before every push (project formatter; check build warnings too — CI may run clippy -D warnings).
- Push, then DO NOT block on CI: pipeline — start the next fix while the previous CI runs. Check CI between fixes and wait for it at the end.
- Run the project's local e2e/integration suites ONCE after the complete fix batch (never concurrently if they share infrastructure).

## 6. Close discipline
- Close an issue only after its commit is pushed AND CI is green on that head.
- Comment naming the commit hash(es), then close, then verify state=closed via the API. Batch closes are fine while other fixes are in flight.

## Principles
- **Simplification, not more mechanisms.** Every refactor must remove complexity (fewer fields, fewer states, fewer places a fact lives), not add abstractions. If a proposal adds a new layer without deleting one, challenge it.
- **One place per fact** — duplicated policy (permit logic, parsing, error mapping) is the top refactoring target; derive or delegate, don't copy.
- Never adopt external review input blindly; cross-check it.
- Never claim a check ran when it did not; report failures and unverified work accurately.
- Respect explicit user constraints ("no writes", "plan only", "don't touch X") and the "checked CLEAN — do not touch" lists.
- Definition of done: all findings filed, decisions posted as comments, fixes pushed, CI green, local e2e green, every issue closed and verified.
