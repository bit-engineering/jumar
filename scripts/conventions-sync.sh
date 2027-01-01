#!/usr/bin/env bash
# conventions-sync.sh — report upstream conventions changes for this project
# and suggest 3-way merges. Read-only, except `advance`, which updates the sync
# line in AGENTS.md after an adopted sync. Never applies patches, never
# touches [project] pointers, the version row, or project files. The patch
# itself is content-agnostic — breaking classification lives in the report.
#
# Usage (from the project root):
#   scripts/conventions-sync.sh check            # report + 3-way merge suggestions (default)
#   scripts/conventions-sync.sh advance [sha]    # move the sync line after adopting
#
# Env:
#   CONVENTIONS_REPO  upstream git URL
#                     (default https://github.com/bit-engineering/conventions.git)
#   CONVENTIONS_REF   upstream branch to diff against (default dev)
#   AGENTS_MD         manifest file (default AGENTS.md)
#
# AGENTS.md format:
#   <!-- conventions-sync: <sha> -->       content pin (script-written on advance)
#   <!-- conventions-version: vX.Y.Z -->   release line (agent-edited on acceptance)
#   - [sync] docs/lang/go.md        # tracked: diffed, patch suggested
#   - [project] docs/MY-PROJECT.md  # project-owned: never touched
#   - [template] docs/AGENTS.template.md → AGENTS.md  # template sync: 3-way merge suggestion into target
#   Pointer rows must start the line (optional leading dash); section headers or
#   prose containing the literals [sync]/[template] are ignored, not parsed.
#
# State (inside .git, never committed):
#   conventions-upstream/   bare cache clone of the upstream repo
#   conventions-sync/diff-head   upstream SHA the last `check` diffed —
#                                `advance` defaults to this, never the live HEAD,
#                                so commits arriving during a discussion stay
#                                unpinned and resurface in the next check
#   conventions-sync/suggested/   per-file 3-way merge results (conflict markers inline)
#
# Requirements: Linux, bash >= 4, git. Tracked files keep their upstream
# relative path in the project, so upstream pathspecs apply here as-is.
set -euo pipefail

CONVENTIONS_REPO="${CONVENTIONS_REPO:-https://github.com/bit-engineering/conventions.git}"
CONVENTIONS_REF="${CONVENTIONS_REF:-dev}"
AGENTS_MD="${AGENTS_MD:-AGENTS.md}"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ -f "$AGENTS_MD" ]] || die "no $AGENTS_MD here — run from the project root"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not inside a git work tree"

GIT_DIR_ABS="$(git rev-parse --absolute-git-dir)"
CACHE="$GIT_DIR_ABS/conventions-upstream"
OUT_DIR="$GIT_DIR_ABS/conventions-sync"
DIFF_HEAD_FILE="$OUT_DIR/diff-head"
mkdir -p "$OUT_DIR"

# --- parse the manifest ---
PIN="$(grep -oE 'conventions-sync:[[:space:]]*[0-9a-f]{7,40}' "$AGENTS_MD" \
	| head -1 | grep -oE '[0-9a-f]{7,40}' || true)"
[[ -n "$PIN" ]] || die "no sync line in $AGENTS_MD — expected: <!-- conventions-sync: <sha> -->"

VERSION_ROW="$(grep -oE 'conventions-version:[[:space:]]*v?[0-9]+\.[0-9]+\.[0-9]+' "$AGENTS_MD" \
	| head -1 | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' || true)"

mapfile -t POINTERS < <({ grep -oE '^[[:space:]]*(-[[:space:]]*)?\[sync\][[:space:]]+[^[:space:]]+' "$AGENTS_MD" || true; } \
	| sed -E 's/.*\[sync\][[:space:]]+//' | sort -u)
(( ${#POINTERS[@]} > 0 )) || die "no [sync] pointers in $AGENTS_MD"

# --- template pointers: [template] <source> → <target> list rows (additive) ---
# Anchored to list rows (line start, optional leading dash): section headers or
# prose containing the literal [template] must never be parsed as rows.
TEMPLATE_ROWS="$(grep -E '^[[:space:]]*(-[[:space:]]*)?\[template\][[:space:]]+' "$AGENTS_MD" || true)"

MODE="${1:-check}"

# --- fetch upstream into a project-local bare cache (inside .git) ---
if [[ ! -d "$CACHE" ]]; then
	git clone --quiet --bare "$CONVENTIONS_REPO" "$CACHE"
fi
git -C "$CACHE" fetch --quiet origin '+refs/heads/*:refs/remotes/origin/*' '+refs/tags/*:refs/tags/*'
UPSTREAM="origin/$CONVENTIONS_REF"
git -C "$CACHE" rev-parse --verify --quiet "$UPSTREAM^{commit}" >/dev/null \
	|| die "upstream ref '$UPSTREAM' not found in $CONVENTIONS_REPO"
PIN_FULL="$(git -C "$CACHE" rev-parse --verify --quiet "$PIN^{commit}" \
	|| die "pinned sha $PIN not found upstream (history rewritten?)")"

case "$MODE" in
advance)
	if [[ -n "${2:-}" ]]; then
		NEW="$2"
	elif [[ -f "$DIFF_HEAD_FILE" ]]; then
		NEW="$(cat "$DIFF_HEAD_FILE")"
		printf 'advancing to the SHA your last check diffed: %s\n' "${NEW:0:7}"
	else
		die "no check recorded — run 'scripts/conventions-sync.sh check' first, or pass a sha explicitly"
	fi
	git -C "$CACHE" rev-parse --verify --quiet "$NEW^{commit}" >/dev/null \
		|| die "sha $NEW not found upstream"
	LIVE="$(git -C "$CACHE" rev-parse "$UPSTREAM")"
	if [[ "$LIVE" != "$NEW" ]]; then
		printf 'note: upstream has moved since your diff (%s) — those commits stay\n' "${LIVE:0:7}"
		printf 'unpinned and will appear in the next check\n'
	fi
	# the script's only write: move the sync line
	sed -i -E "s|(<!--[[:space:]]*conventions-sync:[[:space:]]*)[0-9a-f]{7,40}([[:space:]]*-->)|\1$NEW\2|" "$AGENTS_MD"
	grep -qE "conventions-sync:[[:space:]]*$NEW" "$AGENTS_MD" \
		|| die "failed to update the sync line in $AGENTS_MD"
	rm -f "$DIFF_HEAD_FILE"
	printf 'sync line advanced: %s -> %s\n' "${PIN_FULL:0:7}" "${NEW:0:7}"
	printf 'note: changes in this range that you did not adopt are intentionally\n'
	printf 'dropped from future automatic reports (periodic full checks remain)\n'
	printf 'commit %s together with the adopted changes\n' "$AGENTS_MD"
	;;
check)
	UP_SHA="$(git -C "$CACHE" rev-parse "$UPSTREAM")"
	printf '%s\n' "$UP_SHA" > "$DIFF_HEAD_FILE"
	printf 'pinned:   %s\nupstream: %s (%s)\n\n' "${PIN_FULL:0:7}" "${UP_SHA:0:7}" "$UPSTREAM"
	if [[ "$PIN_FULL" == "$UP_SHA" ]]; then
		printf 'no upstream changes since the pin — nothing to discuss\n'
		exit 0
	fi
	printf '== upstream commits since the pin ==\n'
	git -C "$CACHE" log --oneline --no-decorate "$PIN_FULL..$UP_SHA"
	printf '\n== changes in tracked paths ==\n'
	git -C "$CACHE" diff --stat "$PIN_FULL..$UP_SHA" -- "${POINTERS[@]}"
	# --- 3-way merge suggestions: base = file@pin, ours = local, theirs = file@upstream ---
	SUGGEST_DIR="$OUT_DIR/suggested"
	rm -rf "$SUGGEST_DIR"
	mkdir -p "$SUGGEST_DIR"
	printf '\n== 3-way merge suggestions ==\n'
	printf 'base = file@pin, ours = local, theirs = file@upstream — written under %s (never applied automatically)\n' "$SUGGEST_DIR"
	merged=0; conflicted=0; adapted=0; missing_local=0; upstream_unchanged=0
	while IFS= read -r path; do
		if [[ -z "$path" ]]; then continue; fi
		up=false; base=false; loc=false
		if git -C "$CACHE" cat-file -e "$UP_SHA:$path" 2>/dev/null; then up=true; fi
		if git -C "$CACHE" cat-file -e "$PIN_FULL:$path" 2>/dev/null; then base=true; fi
		if [[ -f "$path" ]]; then loc=true; fi
		if [[ "$up" == true && "$loc" == true && "$base" == true ]]; then
			base_tmp="$(mktemp)"; theirs_tmp="$(mktemp)"
			git -C "$CACHE" show "$PIN_FULL:$path" > "$base_tmp"
			git -C "$CACHE" show "$UP_SHA:$path" > "$theirs_tmp"
			if cmp -s "$base_tmp" "$theirs_tmp"; then
				upstream_unchanged=$((upstream_unchanged+1))
			else
				adapted_file=false
				if ! cmp -s "$path" "$base_tmp"; then adapted_file=true; adapted=$((adapted+1)); fi
				mkdir -p "$SUGGEST_DIR/$(dirname "$path")"
				set +e
				git merge-file -p -L "local (project)" -L "base (pin ${PIN_FULL:0:7})" -L "upstream (${UP_SHA:0:7})" "$path" "$base_tmp" "$theirs_tmp" > "$SUGGEST_DIR/$path"
				rc=$?
				set -e
				if [[ $rc -eq 0 ]]; then
					merged=$((merged+1))
					if [[ "$adapted_file" == true ]]; then
						printf '  clean merge, LOCAL ADAPTATIONS present — review carefully: %s\n' "$path"
					else
						printf '  clean merge: %s\n' "$path"
					fi
				elif [[ $rc -ge 128 ]]; then
					printf '  ERROR merging %s (rc=%s)\n' "$path" "$rc"
				else
					conflicted=$((conflicted+1))
					printf '  CONFLICTS (%s) — hand-merge the markers in %s\n' "$rc" "$SUGGEST_DIR/$path"
				fi
			fi
			rm -f "$base_tmp" "$theirs_tmp"
		elif [[ "$up" == true && "$loc" == false && "$base" == true ]]; then
			missing_local=$((missing_local+1))
			printf '  present upstream, MISSING LOCALLY (existed at pin): %s — discuss copying or intentional deletion\n' "$path"
		fi
	done < <(
		for pointer in "${POINTERS[@]}"; do
			p="${pointer%/}"
			git -C "$CACHE" ls-tree -r --name-only "$UP_SHA" -- "$p"
			git -C "$CACHE" ls-tree -r --name-only "$PIN_FULL" -- "$p"
			if [[ -d "$p" ]]; then find "$p" -type f; elif [[ -f "$p" ]]; then printf '%s\n' "$p"; fi
		done | sort -u
	)
	if [[ $merged -eq 0 && $conflicted -eq 0 && $missing_local -eq 0 ]]; then
		printf 'no content changes in tracked paths (commits touched other files only)\n'
	fi
	printf 'summary: %s clean merges, %s with conflicts, %s with local adaptations, %s missing locally, %s upstream-unchanged\n' "$merged" "$conflicted" "$adapted" "$missing_local" "$upstream_unchanged"
	if [[ -n "$TEMPLATE_ROWS" ]]; then
		printf '\n== template suggestions ==\n'
		while IFS= read -r row; do
			if [[ -z "$row" ]]; then continue; fi
			src="$(sed -E 's/^[[:space:]]*(-[[:space:]]*)?\[template\][[:space:]]+([^[:space:]]+).*/\2/' <<< "$row")"
			dst="$(sed -E 's/.*→[[:space:]]*([^[:space:]]+).*/\1/' <<< "$row")"
			if ! git -C "$CACHE" cat-file -e "$UP_SHA:$src" 2>/dev/null; then
				printf '  template source missing upstream: %s\n' "$src"
				continue
			fi
			base_tmp="$(mktemp)"; theirs_tmp="$(mktemp)"
			git -C "$CACHE" show "$PIN_FULL:$src" > "$base_tmp" 2>/dev/null || : > "$base_tmp"
			git -C "$CACHE" show "$UP_SHA:$src" > "$theirs_tmp"
			if cmp -s "$base_tmp" "$theirs_tmp"; then
				printf '  template unchanged upstream: %s\n' "$src"
			else
				mkdir -p "$SUGGEST_DIR/$(dirname "$dst")"
				set +e
				git merge-file -p -L "project $dst" -L "template@pin (${PIN_FULL:0:7})" -L "template@upstream (${UP_SHA:0:7})" "$dst" "$base_tmp" "$theirs_tmp" > "$SUGGEST_DIR/$dst"
				rc=$?
				set -e
				changed=$(diff "$dst" "$base_tmp" | grep -c '^[<>]' || true)
				base_lines=$(wc -l < "$base_tmp")
				if [[ $rc -gt 0 && $rc -lt 128 && $changed -gt $base_lines ]]; then
					rm -f "$SUGGEST_DIR/$dst"
					printf '  DIVERGED: %s has diverged too far from the template base — review manually, no markers dumped\n' "$dst"
				elif [[ $rc -eq 0 ]]; then
					printf '  clean merge: %s -> %s\n' "$src" "$dst"
				elif [[ $rc -ge 128 ]]; then
					printf '  ERROR merging template %s (rc=%s)\n' "$src" "$rc"
				else
					printf '  CONFLICTS (%s) — hand-merge markers in %s (explicit acceptance required)\n' "$rc" "$SUGGEST_DIR/$dst"
				fi
			fi
			rm -f "$base_tmp" "$theirs_tmp"
		done <<< "$TEMPLATE_ROWS"
	fi
	ADDED="$(git -C "$CACHE" diff --name-only --diff-filter=A "$PIN_FULL..$UP_SHA" -- "${POINTERS[@]}" || true)"
	REMOVED="$(git -C "$CACHE" diff --name-only --diff-filter=D "$PIN_FULL..$UP_SHA" -- "${POINTERS[@]}" || true)"
	if [[ -n "$ADDED" ]]; then
		printf '\n== new upstream files under tracked paths (not yet tracked here) ==\n%s\n' "$ADDED"
		printf 'add a [sync] pointer in %s during the adoption discussion to track them\n' "$AGENTS_MD"
	fi
	if [[ -n "$REMOVED" ]]; then
		printf '\n== removed upstream (your copies are orphaned — discuss removal) ==\n%s\n' "$REMOVED"
	fi
	# --- releases in range (read-only; the version row is agent-edited) ---
	if [[ -n "$VERSION_ROW" ]]; then
		REST="${VERSION_ROW#v}"
		CUR_MAJ="${REST%%.*}"
		CUR_MIN="$(cut -d. -f2 <<< "$REST")"
		printf '\n== releases in range (version row: %s) ==\n' "$VERSION_ROW"
		BREAKING_FOUND=0
		while read -r tag; do
			sha="$(git -C "$CACHE" rev-parse "$tag^{commit}")"
			[[ "$sha" == "$PIN_FULL" ]] && continue
			git -C "$CACHE" merge-base --is-ancestor "$PIN_FULL" "$sha" || continue
			git -C "$CACHE" merge-base --is-ancestor "$sha" "$UP_SHA" || continue
			tmaj="$(cut -d. -f1 <<< "${tag#v}")"
			tmin="$(cut -d. -f2 <<< "${tag#v}")"
			if [[ "$CUR_MAJ" -eq 0 ]]; then
				if [[ "$tmaj" -gt "$CUR_MAJ" ]]; then
					cls="BREAKING (major bump)"; BREAKING_FOUND=1
				elif [[ "$tmin" -gt "$CUR_MIN" ]]; then
					cls="BREAKING (pre-1.0 a-line bump)"; BREAKING_FOUND=1
				else cls="non-breaking"; fi
			else
				if [[ "$tmaj" -gt "$CUR_MAJ" ]]; then
					cls="BREAKING (major bump)"; BREAKING_FOUND=1
				else cls="non-breaking"; fi
			fi
			printf '  %s  %s\n' "$tag" "$cls"
		done < <(git -C "$CACHE" for-each-ref --format='%(refname:short)' refs/tags | sort -V)
		if [[ "$BREAKING_FOUND" -eq 1 ]]; then
			printf 'breaking release present — the conventions-sync skill asks before\n'
			printf 'adopting across it; the version row moves only on explicit acceptance\n'
		fi
	else
		printf '\n(no conventions-version row in %s — add <!-- conventions-version: vX.Y.Z --> for release classification)\n' "$AGENTS_MD"
	fi
	printf '\nnext: discuss adoption in chat, post the decision as an issue comment,\n'
	printf 'review the merged suggestions under %s, apply only what was agreed,\n' "$SUGGEST_DIR"
	printf 'then run: scripts/conventions-sync.sh advance\n'
	printf '(advances to the SHA this check diffed, not the live upstream HEAD)\n'
	;;
*)
	die "unknown mode '$MODE' (expected: check | advance [sha])"
	;;
esac
