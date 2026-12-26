#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/references.sh
# Unit test for this repository's use of ref-index.py, the cross-reference tool of the ai-tools-reftags skill
# in the pinned core release, through tools/generators/ref-index.sh. The tool's own findings -- each driven
# with a fixture it must report and the corrected form it must stay silent on -- are the skill's suite, in the release
# the pin names; what stays here is what this repository adds around it.
#
# The first section holds the tree to its committed index: the index is regenerated and diffed
# against .claude/references.md, and `check` runs over every tracked file. The second drives the one finding the wrapper
# holds rather than the tool: a runtime message carrying a link. Both read the checkout through the wrapper, which names
# the file list once and resolves the tool from the pin, so they skip outside a git checkout and, naming the fetch
# command, where the pin is not in the cache. An empty tree is a valid index, so the first section is green
# before the first reftag. Between them, repositories of the test's own hold what the wrapper adds to `generate`:
# the untracked file it names, the baseline it retires against, and each state in which it refuses before a write.
#
# Hermetic: fixtures are written in the test's own /tmp testdir. Pure text analysis, so it does not need privilege
# of its own.
#
# This file holds reftags as fixture text, so the tree-wide check does not read it (the marker on the next line).
# The fixture text carries `$1` and backticks that are content, not expansions.
# ref-index: ignore-file
# shellcheck disable=SC2016
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WRAPPER="${ROOT}/tools/generators/ref-index.sh"
section "references: the tree's index and the wrapper's message check (unit)"

if ! command -v python3 >/dev/null 2>&1; then
    skip "references" "python3 not available"; finish; exit
fi
if [[ ! -r "${WRAPPER}" ]] || ! git -C "${ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    skip "references" "not a git checkout with tools/generators/ref-index.sh"; finish; exit
fi
# shellcheck source=SCRIPTDIR/../../tools/lib/assets.sh
source "${ROOT}/tools/lib/assets.sh"
if ! RI="$(ai_tools_dev_assets__resolve_tool ref-index)"; then
    skip "references" "the pinned core release is not in the cache; run: ${AI_TOOLS_DEV_ASSETS__FETCH_COMMAND}"; finish; exit
fi
note "tool" "${RI}"

mktestdir

# fixture <relative path> <line...>: write a fixture under TESTDIR, creating its directory.
fixture() {
    local path="$1"; shift
    mkdir -p "${TESTDIR}/$(dirname "${path}")"
    printf '%s\n' "$@" > "${TESTDIR}/${path}"
}
assert_grep() {  # assert_grep <pattern> <text> <description>
    if grep -q -- "$1" <<<"$2"; then pass "$3"; else fail "$3 -- pattern '$1' absent from: $2"; fi
}

# ── The tree is held to its committed index, through the repository wrapper ───────────────────
if out="$(bash "${WRAPPER}" stale 2>&1)"; then
    pass "TEST-RI-01-index-current: .claude/references.md matches a fresh generation"
else
    fail "TEST-RI-01-index-current: ${out}"
fi
if out="$(bash "${WRAPPER}" check 2>&1)"; then
    pass "TEST-RI-02-tree-clean: check reports nothing over the tracked tree"
else
    fail "TEST-RI-02-tree-clean: ${out}"
fi

# ── an untracked file that holds a reftag is named, and the verb's status stays ────────────────
# `generate`, `check` and `stale` read tracked files, so an index generated ahead of `git add` lacks the new file's rows
# and fails TEST-RI-01 in the commit that adds it. The wrapper names each such file on stderr. Driven in a checkout
# of the test's own: the wrapper, the library that resolves the tool, and one tracked source. The control is the run
# before the untracked file exists, and the last case is the same file once it is staged.

# make_checkout <dir>: a repository on `develop`, before its first commit, holding the wrapper, the library
# that resolves the tool, and one tracked source that emits MSG-J2K4.
make_checkout() {
    local dir="$1"
    mkdir -p "${dir}/tools/generators" "${dir}/packaging" "${dir}/.claude" "${dir}/src"
    cp "${WRAPPER}" "${dir}/tools/generators/"
    cp -r "${ROOT}/tools/lib" "${dir}/tools/lib"
    cp "${ROOT}/packaging/VERSION" "${dir}/packaging/"
    printf '%s\n' '#!/usr/bin/env bash' 'die MSG-J2K4 "the first message"' > "${dir}/src/tracked.sh"
    git -C "${dir}" -c init.defaultBranch=develop init -q
    git -C "${dir}" add -A
    # `generate` retires what the index it finds holds, so the checkout starts from an empty one.
    : > "${dir}/.claude/references.md"
}
CHECKOUT="${TESTDIR}/checkout"
make_checkout "${CHECKOUT}"
CHECKOUT_WRAPPER="${CHECKOUT}/tools/generators/ref-index.sh"
if out="$(bash "${CHECKOUT_WRAPPER}" generate 2>&1)" && [[ -s "${CHECKOUT}/.claude/references.md" ]]; then
    if [[ "${out}" != *"untracked"* ]]; then
        pass "TEST-RI-19-untracked-control: a checkout whose reftags are all tracked is reported without a notice"
    else
        fail "TEST-RI-19-untracked-control: ${out}"
    fi
    printf '%s\n' '#!/usr/bin/env bash' 'die MSG-L5M7 "the second message"' > "${CHECKOUT}/src/untracked.sh"
    printf '%s\n' 'a note that holds no reftag' > "${CHECKOUT}/src/plain.txt"
    rc=0; out="$(bash "${CHECKOUT_WRAPPER}" stale 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 && "${out}" == *"1 untracked file(s)"*"src/untracked.sh"* && "${out}" != *"plain.txt"* ]]; then
        pass "TEST-RI-19-untracked-named: stale names the untracked file that holds a reftag and exits 0"
    else
        fail "TEST-RI-19-untracked-named: rc ${rc}; ${out}"
    fi
    git -C "${CHECKOUT}" add src/untracked.sh
    rc=0; out="$(bash "${CHECKOUT_WRAPPER}" stale 2>&1)" || rc=$?
    if [[ "${rc}" -eq 1 && "${out}" == *"is stale"* && "${out}" != *"untracked file(s)"* ]]; then
        pass "TEST-RI-19-untracked-staged: once the file is staged, stale reads it and reports the index"
    else
        fail "TEST-RI-19-untracked-staged: rc ${rc}; ${out}"
    fi
else
    fail "TEST-RI-19-untracked-control: generate did not write an index in the test's checkout; ${out:-}"
fi

# ── generate retires against the index the merge base with develop holds ──────────────────────
# A code minted and dropped on one branch never reached a log line, so `generate` does not record it, where one the main
# line holds takes its row (ref-section-m8p3, .claude/rules/messaging.rule.md). A row written or left out is
# what the assertions read, in the retired file. Each case starts from make_history's repository: `develop` with one
# commit whose index holds MSG-J2K4 and MSG-N7P3, and the branch `topic` with a second one whose index adds MSG-L5M7.
fixture_git() {  # fixture_git <dir> <argument...>: git in a fixture, with an identity and without a signature or a hook
    git -C "$1" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
        -c core.hooksPath=/dev/null "${@:2}"
}
# emit_codes <dir> <code...>: make the fixture's source emit exactly these codes, and stage it.
emit_codes() {
    local dir="$1" code; shift
    { printf '#!/usr/bin/env bash\n'; for code in "$@"; do printf 'die %s "the message of %s"\n' "${code}" "${code,,}"; done; } \
        > "${dir}/src/tracked.sh"
    git -C "${dir}" add -A
}
GENERATE_RC=0 GENERATE_OUT=""
# run_generate <dir>: run the fixture's own wrapper, its output in GENERATE_OUT and its status in GENERATE_RC. git words
# its diagnostics in the invoker's language, and the refusals assert them, so the run takes the C locale.
run_generate() {
    GENERATE_RC=0
    GENERATE_OUT="$(LC_ALL=C bash "$1/tools/generators/ref-index.sh" generate 2>&1)" || GENERATE_RC=$?
}
make_history() {  # make_history <dir>: the repository this section's header states, `topic` checked out
    local dir="$1"
    make_checkout "${dir}"
    emit_codes "${dir}" MSG-J2K4 MSG-N7P3
    run_generate "${dir}"; (( GENERATE_RC == 0 )) || return 1
    fixture_git "${dir}" add -A && fixture_git "${dir}" commit -qm base || return 1
    fixture_git "${dir}" switch -q -c topic || return 1
    emit_codes "${dir}" MSG-J2K4 MSG-N7P3 MSG-L5M7
    run_generate "${dir}"; (( GENERATE_RC == 0 )) || return 1
    grep -q 'MSG-L5M7' "${dir}/.claude/references.md" || return 1
    fixture_git "${dir}" add -A && fixture_git "${dir}" commit -qm topic
}
is_retired() { grep -qs -- "| $2 |" "$1/.claude/.referenced.md"; }   # is_retired <dir> <code>
# generated_digest <dir>: the checksums of the index and the retired file, an absent one by name.
generated_digest() {
    local file
    for file in references.md .referenced.md; do
        if [[ -e "$1/.claude/${file}" ]]; then sha256sum < "$1/.claude/${file}"; else printf 'absent %s\n' "${file}"; fi
    done
}
# refuses_generate <dir> <case> <text> <what>: PASS when `generate` exits non-zero, prints <text>, and leaves the index
# and the retired file as they were. The source it runs over has dropped a code, so a run that went on would change
# both.
refuses_generate() {
    local dir="$1" before
    before="$(generated_digest "${dir}")"
    run_generate "${dir}"
    if [[ "${GENERATE_RC}" -ne 0 && "${GENERATE_OUT}" == *"$3"* && "$(generated_digest "${dir}")" == "${before}" ]]; then
        pass "$2: $4"
    else
        fail "$2: rc ${GENERATE_RC}, want a refusal naming '$3' with both files as they were; ${GENERATE_OUT}"
    fi
}

HISTORY="${TESTDIR}/history"
if ! make_history "${HISTORY}"; then
    fail "TEST-RI-20-baseline: the fixture's history could not be made; ${GENERATE_OUT}"
else
    cp -a "${HISTORY}" "${TESTDIR}/history-develop"
    for copy in no-ref unrelated no-index origin-ref both-refs; do cp -a "${HISTORY}" "${TESTDIR}/history-${copy}"; done

    emit_codes "${HISTORY}" MSG-N7P3
    run_generate "${HISTORY}"
    if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${HISTORY}" MSG-J2K4 && ! is_retired "${HISTORY}" MSG-L5M7; then
        pass "TEST-RI-20-baseline-branch: a branch retires the code the merge base's index holds and not the one it minted"
    else
        fail "TEST-RI-20-baseline-branch: rc ${GENERATE_RC}; ${GENERATE_OUT}"
    fi
    if [[ "${GENERATE_OUT}" == *"dropped MSG-L5M7"* && "${GENERATE_OUT}" != *"dropped MSG-J2K4"* ]]; then
        pass "TEST-RI-20-baseline-named: the code that takes no row is named in the output"
    else
        fail "TEST-RI-20-baseline-named: ${GENERATE_OUT}"
    fi

    # On develop the merge base is HEAD: the committed code is retired, and one that reached the index between two
    # commits is not.
    ON_DEVELOP="${TESTDIR}/history-develop"
    fixture_git "${ON_DEVELOP}" switch -q develop
    emit_codes "${ON_DEVELOP}" MSG-J2K4 MSG-N7P3 MSG-Q8R2
    run_generate "${ON_DEVELOP}"
    if [[ "${GENERATE_RC}" -eq 0 ]] && grep -q 'MSG-Q8R2' "${ON_DEVELOP}/.claude/references.md"; then
        emit_codes "${ON_DEVELOP}" MSG-N7P3
        run_generate "${ON_DEVELOP}"
        if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${ON_DEVELOP}" MSG-J2K4 && ! is_retired "${ON_DEVELOP}" MSG-Q8R2; then
            pass "TEST-RI-20-baseline-develop: on develop the committed code is retired and the uncommitted one is not"
        else
            fail "TEST-RI-20-baseline-develop: rc ${GENERATE_RC}; ${GENERATE_OUT}"
        fi
    else
        fail "TEST-RI-20-baseline-develop: the index does not hold the code to drop; rc ${GENERATE_RC}; ${GENERATE_OUT}"
    fi

    # A clone without a local develop reads origin's.
    ORIGIN_REF="${TESTDIR}/history-origin-ref"
    fixture_git "${ORIGIN_REF}" update-ref refs/remotes/origin/develop refs/heads/develop
    fixture_git "${ORIGIN_REF}" branch -q -D develop
    emit_codes "${ORIGIN_REF}" MSG-N7P3
    run_generate "${ORIGIN_REF}"
    if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${ORIGIN_REF}" MSG-J2K4 && ! is_retired "${ORIGIN_REF}" MSG-L5M7; then
        pass "TEST-RI-20-baseline-origin: without a local develop the baseline is origin's"
    else
        fail "TEST-RI-20-baseline-origin: rc ${GENERATE_RC}; ${GENERATE_OUT}"
    fi

    # With both refs in the clone the nearer one decides, whichever is behind: a branch cut from the newer commit drops
    # a code that commit's index added, and the code is on the main line.
    BOTH_REFS="${TESTDIR}/history-both-refs"
    fixture_git "${BOTH_REFS}" switch -q -c newer develop
    emit_codes "${BOTH_REFS}" MSG-J2K4 MSG-N7P3 MSG-Q8R2
    run_generate "${BOTH_REFS}"
    fixture_git "${BOTH_REFS}" add -A && fixture_git "${BOTH_REFS}" commit -qm newer
    fixture_git "${BOTH_REFS}" switch -q -c cut-from-newer
    for behind in local origin; do
        dir="${TESTDIR}/history-behind-${behind}"
        cp -a "${BOTH_REFS}" "${dir}"
        if [[ "${behind}" == local ]]; then
            fixture_git "${dir}" update-ref refs/remotes/origin/develop refs/heads/newer
        else
            fixture_git "${dir}" update-ref refs/remotes/origin/develop refs/heads/develop
            fixture_git "${dir}" update-ref refs/heads/develop refs/heads/newer
        fi
        emit_codes "${dir}" MSG-J2K4 MSG-N7P3
        run_generate "${dir}"
        if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${dir}" MSG-Q8R2; then
            pass "TEST-RI-20-baseline-behind-${behind}: with the ${behind} develop behind, a code of the newer one is retired"
        else
            fail "TEST-RI-20-baseline-behind-${behind}: rc ${GENERATE_RC}; ${GENERATE_OUT}"
        fi
    done

    # Each state in which git does not give the baseline. A run without one would retire MSG-L5M7, so each refuses.
    NO_REF="${TESTDIR}/history-no-ref"
    fixture_git "${NO_REF}" branch -q -D develop
    emit_codes "${NO_REF}" MSG-N7P3
    refuses_generate "${NO_REF}" TEST-RI-21-no-develop "fatal: Not a valid object name refs/remotes/origin/develop" \
        "a clone without a develop refuses with git's diagnostic, both files as they were"
    # git does not print a diagnostic where two histories share no commit, so the wrapper's line names the state.
    UNRELATED="${TESTDIR}/history-unrelated"
    fixture_git "${UNRELATED}" switch -q --orphan unrelated
    fixture_git "${UNRELATED}" checkout -q topic -- .
    fixture_git "${UNRELATED}" commit -qm unrelated
    emit_codes "${UNRELATED}" MSG-N7P3
    refuses_generate "${UNRELATED}" TEST-RI-21-no-merge-base "git does not find a merge base of HEAD and develop" \
        "a history that shares no commit with develop refuses, both files as they were"
    NO_INDEX="${TESTDIR}/history-no-index"
    fixture_git "${NO_INDEX}" switch -q develop
    fixture_git "${NO_INDEX}" rm -q --cached .claude/references.md
    fixture_git "${NO_INDEX}" commit -qm 'drop the index'
    emit_codes "${NO_INDEX}" MSG-N7P3
    refuses_generate "${NO_INDEX}" TEST-RI-21-no-index "fatal: path '.claude/references.md' exists on disk, but not in" \
        "a merge base without an index refuses with git's diagnostic, both files as they were"
fi

# A repository git named to the caller is not the one a fixture command reaches: the harness clears the variables. Read
# alone, without a write, and beside a child that did not source the harness, which is what they do to `git -C`.
CALLER="${TESTDIR}/caller"
git -c init.defaultBranch=develop init -q "${CALLER}"
git -c init.defaultBranch=develop init -q "${TESTDIR}/fixture-repository"
read_git_dir() {  # read_git_dir <bash text>: the git directory a child holding the caller's GIT_DIR resolves after <bash text>
    GIT_DIR="${CALLER}/.git" bash -c "$1"$'\ngit -C "$2" rev-parse --absolute-git-dir' "${BASH_SOURCE[0]}" \
        "${ROOT}/tests/lib/harness.sh" "${TESTDIR}/fixture-repository" 2>/dev/null
}
if [[ "$(read_git_dir ':')" == "${CALLER}/.git" && "$(read_git_dir 'source "$1"')" == "${TESTDIR}/fixture-repository/.git" ]]; then
    pass "TEST-RI-24-caller-repository: a fixture command reaches the fixture's repository under the caller's GIT_DIR"
else
    fail "TEST-RI-24-caller-repository: without the harness '$(read_git_dir ':')', with it '$(read_git_dir 'source "$1"')'"
fi

# The one state without a baseline: before the first commit each code the tree dropped is retired.
UNBORN="${TESTDIR}/unborn"
make_checkout "${UNBORN}"
run_generate "${UNBORN}"
if [[ "${GENERATE_RC}" -eq 0 ]] && grep -q 'MSG-J2K4' "${UNBORN}/.claude/references.md"; then
    emit_codes "${UNBORN}" MSG-N7P3
    run_generate "${UNBORN}"
    if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${UNBORN}" MSG-J2K4; then
        pass "TEST-RI-22-first-commit: a repository before its first commit retires what the tree dropped"
    else
        fail "TEST-RI-22-first-commit: rc ${GENERATE_RC}; ${GENERATE_OUT}"
    fi
else
    fail "TEST-RI-22-first-commit: generate did not write an index holding the code; rc ${GENERATE_RC}; ${GENERATE_OUT}"
fi

# A file deleted without `git rm` is still listed by git, and the tool cannot read it. The control is the same tree once
# the deletion is staged.
DELETED_REMEDY=$'Restore each one (git restore) or stage its deletion (git rm), then run: bash tools/generators/ref-index.sh generate\n'
printf '%s\n' '#!/usr/bin/env bash' 'die MSG-S4T6 "the message of the deleted file"' > "${UNBORN}/src/deleted.sh"
git -C "${UNBORN}" add -A
run_generate "${UNBORN}"
rm -- "${UNBORN}/src/deleted.sh"
refuses_generate "${UNBORN}" TEST-RI-23-deleted "${DELETED_REMEDY}  src/deleted.sh" \
    "a tracked file deleted without git rm is named, both files as they were"
git -C "${UNBORN}" rm -q -- src/deleted.sh
run_generate "${UNBORN}"
if [[ "${GENERATE_RC}" -eq 0 ]] && is_retired "${UNBORN}" MSG-S4T6; then
    pass "TEST-RI-23-deleted-staged: once the deletion is staged, generate runs and retires the file's code"
else
    fail "TEST-RI-23-deleted-staged: rc ${GENERATE_RC}; ${GENERATE_OUT}"
fi
# The retired file is outside what files() lists, and a run without it would write it anew with this run's row alone.
emit_codes "${UNBORN}"
rm -- "${UNBORN}/.claude/.referenced.md"
refuses_generate "${UNBORN}" TEST-RI-23-deleted-retired-file "${DELETED_REMEDY}  .claude/.referenced.md (restore this one" \
    "a deleted retired file is named as one to restore, and not written anew"

# ── messages: the link shapes a runtime message may not carry ─────────────────────────────────
# This one finding belongs to the repository wrapper. A message string is not prose, so the checker that skips a quoted
# span never reads it, and knowing that a code in the first argument makes an emit call is repository knowledge. Each
# link shape is driven with the resolvable form beside it, and the pair that must stay silent is what keeps the pattern
# off an ordinary message: a page name in parentheses reads as a Markdown link to a looser pattern, and an option set
# carries the pipe a row escapes. The non-ASCII case is the one a character-set rule would miss, every scheme being
# spelled in ASCII whatever follows it.
fixture src/links.sh '#!/usr/bin/env bash' \
    'die MSG-B4T6 "read https://example.com/rule first"' \
    'warn MSG-C5V7 "read [the manual](docs/x.md) first"' \
    'note MSG-D6W8 '"'"'<a href="x">open</a>'"'"'' \
    'die MSG-F7X9 "read https://exämple.test/ünicode"' \
    'die MSG-G8Y2 "read ai-tools-messages(7) for every code"' \
    'warn MSG-H9Z3 "the option set is --scope minimal|full"'
LINKS_RC=0
LINKS_OUT="$(bash "${WRAPPER}" messages "${TESTDIR}/src/links.sh" 2>&1)" || LINKS_RC=$?
reports_link() {  # reports_link <code> <case>: PASS when the code is reported as a link
    assert_grep "message-link \[$1\]" "${LINKS_OUT}" "$2: reports message-link [$1]"
}
reports_link MSG-B4T6 TEST-RI-18-message-url
reports_link MSG-C5V7 TEST-RI-18-message-markdown
reports_link MSG-D6W8 TEST-RI-18-message-anchor
reports_link MSG-F7X9 TEST-RI-18-message-non-ascii-url
if [[ "${LINKS_RC}" -eq 1 ]]; then
    pass "TEST-RI-18-message-status: a message-link finding exits 1"
else
    fail "TEST-RI-18-message-status: rc ${LINKS_RC}; ${LINKS_OUT}"
fi
if ! grep -q -e 'MSG-G8Y2' -e 'MSG-H9Z3' <<<"${LINKS_OUT}"; then
    pass "TEST-RI-18-message-clean: a page name in parentheses and an option set are not links"
else
    fail "TEST-RI-18-message-clean: reported a message carrying no link; ${LINKS_OUT}"
fi
# The line is resolved from the emit call, so a report is clickable from the transcript.
assert_grep "src/links.sh:2: message-link" "${LINKS_OUT}" \
    "TEST-RI-18-message-line: the finding names the line the code is emitted on"

finish
