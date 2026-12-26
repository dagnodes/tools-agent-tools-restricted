#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/prose-width.sh
# The width gate: holds every tracked file in this repository's format scope to its column, as references.sh holds
# the tree to its index. The scope is tools/lib/format-scope.sh's, the one tools/format.sh formats, so the gate
# and the formatter read one set of patterns. The checker is the pinned core release's prose-check.py, which is
# read-only: the formatter fills, and a gate does not write. `--wrap` measures a page and a source comment
# and `--config-header` a config header, each at the column the checker resolves for the file. `--wrap` runs the prose
# checks as well, which are the writing pass's, so the gate counts the `comment-width`, `document-width`, `header-width`
# and `tie-ending` findings alone and prints each with its line (tests/lib/prose-findings.sh). A tie ending is
# a paragraph line whose last word belongs to the line after it; the words are the formatter's own list, in the pinned
# ai-tools-assets-tools release.
#
# The first section runs the gate over a fixture repository holding one over-width line of each kind, beside a vendored
# file, a file outside the scope and an untracked page that are over their columns too, and then over the corrected
# form, then over a tie ending the same way, so the gate shows it reports what it exists to report before its verdict
# on the tree is read. A checker that could not run -- an exit above 1, or anything on stderr, which is where it reports
# a path it cannot read -- fails the case, as does a tree git cannot list, so a file the gate did not measure is
# reported and not passed. The second section measures the tree. Skipped outside a git checkout and, naming the fetch
# command, where a pin is not in the cache.
#
# Hermetic: the fixture repository is written in the test's own /tmp testdir. Pure text analysis, so it does not need
# privilege of its own.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
section "prose-width: every in-scope file at its column, no line ending on a tie word (unit)"

if ! command -v python3 >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
    skip "prose-width" "python3 or git not available"; finish; exit
fi
if [[ ! -r "${ROOT}/tools/lib/format-scope.sh" ]] || ! git -C "${ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    skip "prose-width" "not a git checkout with tools/lib/format-scope.sh"; finish; exit
fi
# shellcheck source=SCRIPTDIR/../../tools/lib/assets.sh
source "${ROOT}/tools/lib/assets.sh"
# shellcheck source=SCRIPTDIR/../../tools/lib/format-scope.sh
source "${ROOT}/tools/lib/format-scope.sh"
# shellcheck source=SCRIPTDIR/../lib/prose-findings.sh
source "${ROOT}/tests/lib/prose-findings.sh"
if ! CHECKER="$(ai_tools_dev_assets__resolve_tool prose-check)" || ! FORMATTERS="$(ai_tools_dev_assets__resolve_tool formatters)"; then
    skip "prose-width" "the pinned tools are not in the cache; run: ${AI_TOOLS_DEV_ASSETS__FETCH_COMMAND}"; finish; exit
fi
TIE_LIST="${FORMATTERS}/emacs/ai-tools-fill.el"
note "checker" "${CHECKER}"
note "tie list" "${TIE_LIST}"

# in_scope <path>: 0 when the root-relative <path> matches a scope pattern and neither a vendored nor a held-out one,
# `*` crossing a `/`, as the formatter matches the patterns tools/format.sh hands it.
in_scope() {
    local pattern
    for pattern in "${AI_TOOLS_FORMAT_SCOPE__VENDORED[@]}" "${AI_TOOLS_FORMAT_SCOPE__HELD_OUT[@]}"; do
        [[ "$1" == ${pattern} ]] && return 1
    done
    for pattern in "${AI_TOOLS_FORMAT_SCOPE__PATTERNS[@]}"; do
        [[ "$1" == ${pattern} ]] && return 0
    done
    return 1
}

# The gate's result: WIDTH_OUT holds each width and tie finding with the line it quotes, and each checker failure;
# WIDTH_RC is 0 with neither, 1 with a finding, 2 where the checker or the file listing could not run. WIDTH_FILES
# counts the files measured.
WIDTH_OUT="" WIDTH_RC=0 WIDTH_FILES=0

# run_checker <repo> <checker-argument>...: run the checker from <repo> and add its findings to the result.
run_checker() {
    if ! read_prose_findings "${CHECKER}" "$@"; then
        WIDTH_OUT+="${PROSE_FINDINGS}"$'\n'
        WIDTH_RC=2
    elif [[ -n "${PROSE_FINDINGS}" ]]; then
        WIDTH_OUT+="${PROSE_FINDINGS}"$'\n'
        (( WIDTH_RC == 2 )) || WIDTH_RC=1
    fi
}

# measure_widths <repo>: run the gate over the tracked files of <repo> in the scope, a config header
# through `--config-header` and every other file through `--wrap`.
measure_widths() {
    local repo="$1" f
    local -a tracked=() wrapped=() headers=()
    WIDTH_OUT="" WIDTH_RC=0
    if ! git -C "${repo}" ls-files -z > "${TESTDIR}/tracked" 2>&1; then
        WIDTH_OUT="git ls-files could not list ${repo}: $(head -c 300 "${TESTDIR}/tracked")"$'\n'
        WIDTH_RC=2
        return 0
    fi
    mapfile -d '' -t tracked < "${TESTDIR}/tracked"
    for f in "${tracked[@]}"; do
        in_scope "${f}" || continue
        if [[ "${f}" == ${AI_TOOLS_FORMAT_SCOPE__CONFIG_HEADERS} ]]; then headers+=("${f}"); else wrapped+=("${f}"); fi
    done
    WIDTH_FILES=$(( ${#wrapped[@]} + ${#headers[@]} ))
    if (( ${#wrapped[@]} )); then run_checker "${repo}" --wrap --tie-list "${TIE_LIST}" -- "${wrapped[@]}"; fi
    if (( ${#headers[@]} )); then run_checker "${repo}" --config-header -- "${headers[@]}"; fi
}

assert_grep() {  # assert_grep <pattern> <text> <description>
    if grep -q -- "$1" <<<"$2"; then pass "$3"; else fail "$3 -- pattern '$1' absent from: $2"; fi
}
refute_grep() {  # refute_grep <pattern> <text> <description>
    if ! grep -q -- "$1" <<<"$2"; then pass "$3"; else fail "$3 -- pattern '$1' present in: $2"; fi
}

# ── The gate over a fixture: one line over each column, then the corrected form ──────────────
mktestdir
repo="${TESTDIR}/repo"
mkdir -p "${repo}/docs" "${repo}/src/etc" "${repo}/src/usr/local/lib/ai-tools/typesafe"
long="$(printf 'word %.0s' $(seq 1 30))"   # 150 columns of prose, over every column
short="a line inside every column"
write_fixture() {  # write_fixture <text>: the in-scope files, each holding <text> where its column is measured
    printf '#!/usr/bin/env bash\n# %s\nx=1\n' "$1" > "${repo}/script.sh"
    printf '# A page\n\n%s\n' "$1" > "${repo}/docs/page.md"
    printf '# %s\nKEY=value\n' "$1" > "${repo}/src/etc/x.conf"
}
write_fixture "${long}"
printf '#!/usr/bin/env bash\n# %s\n' "${long}" > "${repo}/src/usr/local/lib/ai-tools/typesafe/client.sh"
printf '[Unit]\n# %s\nDescription=x\n' "${long}" > "${repo}/unit.service"
for held in "${AI_TOOLS_FORMAT_SCOPE__HELD_OUT[@]}"; do
    mkdir -p "${repo}/${held%/*}"; printf '# %s\n\n%s\n' "${long}" "${long}" > "${repo}/${held}"
done
git -C "${repo}" init -q
git -C "${repo}" add -A
printf '# Untracked\n\n%s\n' "${long}" > "${repo}/notes.md"

measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 1 ]]; then
    pass "TEST-PW-01-over-status: an over-width line fails the gate"
else
    fail "TEST-PW-01-over-status: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi
assert_grep "script.sh:2: comment-width \[151>120\]" "${WIDTH_OUT}" \
    "TEST-PW-02-comment: a source comment is reported at 120 with its file and line"
assert_grep "docs/page.md:3: document-width \[149>79\]" "${WIDTH_OUT}" \
    "TEST-PW-02-document: a page under docs/ is reported at 79"
assert_grep "src/etc/x.conf:1: header-width \[151>72\]" "${WIDTH_OUT}" \
    "TEST-PW-02-header: a config header is reported at 72"
refute_grep "typesafe/" "${WIDTH_OUT}" "TEST-PW-03-vendored: a vendored file is not measured"
for held in "${AI_TOOLS_FORMAT_SCOPE__HELD_OUT[@]}"; do
    refute_grep "${held}" "${WIDTH_OUT}" "TEST-PW-03-held-out: ${held##*/}, which the scope holds out, is not measured"
done
refute_grep "unit.service" "${WIDTH_OUT}" "TEST-PW-03-outside: a file outside the scope is not measured"
refute_grep "notes.md" "${WIDTH_OUT}" "TEST-PW-03-untracked: an untracked file is not measured"

write_fixture "${short}"
measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 0 && -z "${WIDTH_OUT}" ]]; then
    pass "TEST-PW-04-clean: the corrected form passes with no output"
else
    fail "TEST-PW-04-clean: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi

# A paragraph line that ends on a tie word fails the gate with no line over its column, on a page and in a source
# comment, and the same words broken before it pass. A finding of another check is not the gate's: the control is
# the checker's own report of it.
printf '# A page\n\nThis line is short and ends on the\nword before its noun.\n' > "${repo}/docs/page.md"
printf '#!/usr/bin/env bash\n# This line is short and ends on the\n# word before its noun.\nx=1\n' > "${repo}/script.sh"
measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 1 ]]; then
    pass "TEST-PW-07-tie-status: a tie ending fails the gate"
else
    fail "TEST-PW-07-tie-status: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi
assert_grep "docs/page.md:3: tie-ending \[the\]" "${WIDTH_OUT}" "TEST-PW-07-tie-document: a page's line is reported with its word"
assert_grep "script.sh:2: tie-ending \[the\]" "${WIDTH_OUT}" "TEST-PW-07-tie-comment: a source comment's line is reported with its word"
refute_grep "-width \[" "${WIDTH_OUT}" "TEST-PW-07-tie-alone: neither line is over its column"
printf '#!/usr/bin/env bash\n# This line is short and ends\n# on the word before its noun.\nx=1\n' > "${repo}/script.sh"
printf '# A page\n\nThis line is short and ends\non the word before its noun.\n' > "${repo}/docs/page.md"
measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 0 && -z "${WIDTH_OUT}" ]]; then
    pass "TEST-PW-07-tie-clean: the corrected form passes with no output"
else
    fail "TEST-PW-07-tie-clean: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi
printf '# A page\n\nThe helper grants nothing.\n' > "${repo}/docs/page.md"
measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 0 ]] && ! python3 "${CHECKER}" --wrap --tie-list "${TIE_LIST}" -- "${repo}/docs/page.md" >/dev/null 2>&1; then
    pass "TEST-PW-08-other-label: a finding of the writing checks is not counted"
else
    fail "TEST-PW-08-other-label: rc ${WIDTH_RC}; ${WIDTH_OUT}; the checker: $(python3 "${CHECKER}" --wrap -- "${repo}/docs/page.md" 2>&1 | awk 'NR <= 2')"
fi

# A checker that did not check fails the gate by its status alone and by its stderr alone.
write_checker_stubs "${TESTDIR}"
released_checker="${CHECKER}"
for stub in exit-2 stderr-at-0; do
    CHECKER="${TESTDIR}/${stub}.py"
    measure_widths "${repo}"
    if [[ "${WIDTH_RC}" -eq 2 ]]; then
        pass "TEST-PW-09-checker-${stub}: a checker that did not check fails the gate"
    else
        fail "TEST-PW-09-checker-${stub}: rc ${WIDTH_RC}; ${WIDTH_OUT}"
    fi
done
CHECKER="${released_checker}"

# The checker reports a tracked file missing from the working tree on its stderr and exits 0; the gate fails
# on the stderr line.
rm -f "${repo}/script.sh"
measure_widths "${repo}"
if [[ "${WIDTH_RC}" -eq 2 ]]; then
    pass "TEST-PW-05-unreadable: a path the checker cannot read fails the gate"
else
    fail "TEST-PW-05-unreadable: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi
assert_grep "script.sh" "${WIDTH_OUT}" "TEST-PW-05-unreadable-named: the failure names the path"

# A directory git cannot list fails the gate rather than reading as a tree without files.
mkdir -p "${TESTDIR}/not-a-repo"
measure_widths "${TESTDIR}/not-a-repo"
if [[ "${WIDTH_RC}" -eq 2 ]]; then
    pass "TEST-PW-06-unlisted: a tree git cannot list fails the gate"
else
    fail "TEST-PW-06-unlisted: rc ${WIDTH_RC}; ${WIDTH_OUT}"
fi

# ── The tree ──────────────────────────────────────────────────────────────────────────────────
# A failure is one line per finding, each naming the file, the line, and the column or the tie word;
# `bash tools/format.sh <file>` fills the file, and a tie ending it leaves is reworded.
measure_widths "${ROOT}"
if [[ "${WIDTH_RC}" -eq 0 && "${WIDTH_FILES}" -gt 0 ]]; then
    pass "TEST-PW-10-tree: each of the ${WIDTH_FILES} in-scope tracked files is at its column, with no tie ending"
elif [[ "${WIDTH_RC}" -eq 0 ]]; then
    fail "TEST-PW-10-tree: the listing of ${ROOT} held no file in the scope"
else
    while IFS= read -r line; do
        [[ -z "${line}" || "${line}" == ' '* ]] || fail "TEST-PW-10-tree: ${line}"
    done <<<"${WIDTH_OUT}"
fi

finish
