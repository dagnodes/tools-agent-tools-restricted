#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/errexit-ends.sh
# Hermetic check that no test source holds a command that ends the file ahead of its result line: a function that ends
# on a `&&` chain and is called or captured with no guard, and a numbered search read into a variable with none.
#
# The gap this closes: the first is false where its row has no work to do, and the second does not match once the text
# it anchors on is reworded, so a test that was to report either state ends without a FAIL and without its counts,
# and the run names a file that broke instead of the row. tests/lib/errexit-ends.py reads the test sources for them.
#
# Four sections. The first pins the shell's side, so a bash that changed it would show here. The second proves
# the scanner on fixtures holding each form it reports beside each it must leave alone. The third reads the tree.
# The fourth drives a form the scanner does not follow, a status read by the command after a bare call, over the skips
# integration/selinux.sh decides with one. Pure text over the sources; runs without root and skips outside a checkout.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCANNER="${ROOT}/tests/lib/errexit-ends.py"
section "no test source ends ahead of its result line (unit)"

if [[ ! -d "${ROOT}/src" ]]; then
    skip "early ends" "not a source checkout (no ${ROOT}/src)"
    finish; exit
fi
if ! command -v python3 >/dev/null 2>&1; then
    skip "early ends" "python3 not available"
    finish; exit
fi
mktestdir

# ── The mechanism ────────────────────────────────────────────────────────────
# ends_ahead <body>: succeed where a file with this body exits before its last line.
ends_ahead() { [[ "$(bash -c "set -euo pipefail"$'\n'"$1"$'\n'"echo reached" 2>/dev/null || true)" != *reached* ]]; }
if ends_ahead 'row() { [[ -n "" ]] && echo work; }; row' && ends_ahead 'at="$(grep -n absent <<<text | cut -d: -f1)"' \
        && ! ends_ahead 'row() { [[ -n "" ]] && echo work; }; row || true' \
        && ! ends_ahead 'at="$(grep -n absent <<<text | cut -d: -f1 || true)"'; then
    pass "a bare call that ends on a false chain and an anchor that does not match each end the file, and a guard keeps it"
else
    fail "bash does not end a file on the two shapes as this check reads them"
fi

# ── The scanner on known input ───────────────────────────────────────────────
# scan <file>...: set report to `<line> <shape>` for each finding, one a line, and scan_rc to the exit status.
scan() {
    scan_rc=0
    raw="$(python3 "${SCANNER}" "$@" 2>&1)" || scan_rc=$?
    report="$(sed -n 's/^[^:]*:\([0-9]*\): \([a-z]*\): .*/\1 \2/p' <<<"${raw}")"
}
# reported_lines <file> <shape>: the lines of <file> that carry the comment `# <shape>`, as scan reports them.
reported_lines() { grep -n "# $2\$" "$1" | sed "s/^\([0-9]*\):.*/\1 $2/"; }

chains="${TESTDIR}/chains.sh"
cat > "${chains}" <<'FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
one_line() { [[ -n "$1" ]] && pass "$1"; }       # chain
one_line ""
last_of_several() {
    local count=0
    count=1
    [[ "${count}" == 2 ]] \
        && pass "two"
}
last_of_several
in_a_branch() {
    if [[ -n "$1" ]]; then
        [[ "$1" == x ]] && pass "x"             # chain
    fi
}
in_a_branch y
in_a_loop() { for word in "$@"; do [[ "${word}" == x ]] && pass "x"; done; }       # chain
in_a_loop y
in_a_group() { { [[ "$1" == x ]] && pass "x"; } 2>/dev/null; }       # chain
in_a_group y | cat
in_an_arm() {
    case "$1" in
        x) pass "x" ;;
        *) (( $# > 1 )) && pass "several" ;;             # chain
    esac
}
called_in_a_function() { in_an_arm y; return 0; }
called_in_a_function
is_x() { [[ -n "$1" ]] && [[ "$1" == x ]]; }
if is_x y; then pass "x"; fi
while is_x y; do :; done
! is_x y
is_x y || pass "not x"
is_x y && pass "x"
answer="$(is_x y || echo no)"
answer="$(is_x y)" || answer=""
print_if_x() { for word in "$@"; do [[ "${word}" == x ]] && { printf 'x'; return 0; }; done; }       # chain
answer="$(print_if_x y)"
echo "$(is_x y)"
ends_on_fail() { [[ -n "$1" ]] && pass "$1" || fail "$1"; }
ends_on_fail ""
ends_on_return() { [[ -n "$1" ]] && pass "$1"; return 0; }
ends_on_return ""
test_alone() { [[ -n "$1" && "$1" == x ]]; }
test_alone y || true
in_a_condition() { if [[ -n "$1" ]] && [[ "$1" == x ]]; then pass "x"; fi; }
in_a_condition y
never_called() { [[ -n "$1" ]] && pass "$1"; }
only_in_a_guard() { is_x y; }
only_in_a_guard || true
quoted() { printf '%s\n' '[[ -n "" ]] && pass
  x'; }
quoted
with_a_heredoc() {
    cat <<TEXT
[[ -n "" ]] && pass
TEXT
}
with_a_heredoc
set +e
one_line ""
last_of_several
set -e
bash -c 'inner() { [[ -n "" ]] && echo x; }; inner'
FIXTURE
# The chain of last_of_several opens on the line ahead of its `&&`, where a comment would break the continuation.
want="$({ reported_lines "${chains}" chain; echo "8 chain"; } | sort -n)"
scan "${chains}"
if (( scan_rc == 1 )) && [[ "${report}" == "${want}" ]]; then
    pass "the scanner reports each function that ends on a false chain and is called bare: on one line, continued, in the last branch, loop, group or arm, from a pipeline, from another function, captured by an assignment"
    pass "and leaves alone a predicate under if, while and !, a call with || or && after it, a chain ending in || fail, a last command that is no chain, a function not called, a call after set +e"
else
    fail "the chain fixture: rc=${scan_rc}, want: $(tr '\n' ',' <<<"${want}") report: ${raw}"
fi

anchors="${TESTDIR}/anchors.sh"
cat > "${anchors}" <<'FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
at="$(grep -n -m1 -E '^x' "${file}" | cut -d: -f1)"       # anchor
at="$(grep -m1 -n 'x' "${file}" | cut -d: -f1)"       # anchor
at="$(grep -m1 -nF 'x' <<<"${text}")"; at="${at%%:*}"       # anchor
at="$(command grep -nxF "x" "${file}" | cut -d: -f1 | awk 'NR == 1')"       # anchor
at="$(grep -n 'x' "${file}" | tail -n1 | cut -d: -f1)"       # anchor
at=$(grep --line-number 'x' "${file}")       # anchor
first=1 at="$(grep -n 'x' "${file}")"       # anchor
if [[ -r "${file}" ]]; then
    at="$(grep -n 'x' "${file}" \
        | cut -d: -f1)"
fi
read_anchor() {
    local at
    at="$(grep -n 'x' "${file}" | cut -d: -f1)"       # anchor
    [[ -n "${at}" ]] || fail "no x"
}
read_anchor
at="$(grep -n 'x' "${file}" | cut -d: -f1 || true)"
at="$(grep -n 'x' "${file}" | cut -d: -f1)" || true
at="$(grep -n 'x' "${file}" | cut -d: -f1)" || at=""
at="$(grep -n 'x' "${file}")" && pass "x"
if at="$(grep -n 'x' "${file}")"; then pass "x"; fi
at="$(grep -n 'x' "${file}"; true)"
count="$(grep -c 'x' "${file}" || true)"
text="$(grep -e -n "${file}" | cat)" || true
word="$(grep -- -n "${file}")" || true
listing="$(sed -n 'p' "${file}" | grep 'x' || true)"
fail "at $(grep -n 'x' "${file}")"
print_anchor() { local at; at="$(grep -n 'x' "${file}")"; printf '%s\n' "${at}"; }
shown="$(print_anchor)"
printf '%s\n' 'at="$(grep -n x f)"'
# at="$(grep -n x f)"
( at="$(grep -n 'x' "${file}")" ) || true
FIXTURE
# The continued one opens where a comment would break it.
want="$({ reported_lines "${anchors}" anchor; echo "11 anchor"; } | sort -n)"
scan "${anchors}"
if (( scan_rc == 1 )) && [[ "${report}" == "${want}" ]]; then
    pass "the scanner reports each numbered search captured bare: in either option order, over a file or a here-string, with stages after it or none, behind command, in a function called bare"
    pass "and leaves alone one guarded inside or outside the substitution, one in a condition, a count, a search that is not numbered, one a substitution runs, quoted text"
else
    fail "the anchor fixture: rc=${scan_rc}, want: $(tr '\n' ',' <<<"${want}") report: ${raw}"
fi

# A function a test sources from tests/lib is known in the file that names it, and a file without errexit is not read.
mkdir -p "${TESTDIR}/lib"
printf '%s\n' '#!/usr/bin/env bash' 'shared() { [[ -n "$1" ]] && pass "$1"; }' > "${TESTDIR}/lib/shared.sh"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'source "${here}/lib/shared.sh"' 'shared ""' > "${TESTDIR}/caller.sh"
printf '%s\n' '#!/usr/bin/env bash' 'set -uo pipefail' 'row() { [[ -n "" ]] && pass; }' 'row' \
    'at="$(grep -n x f)"' > "${TESTDIR}/lenient.sh"
scan "${TESTDIR}/lib/shared.sh" "${TESTDIR}/caller.sh" "${TESTDIR}/lenient.sh"
if (( scan_rc == 1 )) && [[ "${report}" == "2 chain" && "${raw}" == "${TESTDIR}/lib/shared.sh:2:"*"${TESTDIR}/caller.sh:4:"* ]]; then
    pass "a function of a sourced library is reported at its chain with the file that calls it, and a file without errexit is not read"
else
    fail "the library fixture: rc=${scan_rc}, report: ${raw}"
fi
printf '%s\n' '#!/usr/bin/env bash' 'set -e' "printf 'an unclosed quote" > "${TESTDIR}/unclosed.sh"
scan "${TESTDIR}/unclosed.sh" "${TESTDIR}/absent.sh"
if (( scan_rc == 1 )) && [[ "$(grep -c ': unparsed: ' <<<"${raw}")" == 2 ]]; then
    pass "a file with an unclosed quote and a file that does not exist are each reported as unparsed"
else
    fail "unparsed inputs: rc=${scan_rc}, report: ${raw}"
fi

# ── The tree ─────────────────────────────────────────────────────────────────
# find's status is read, since a subtree it could not list would leave its files out of a clean report.
if ! find "${ROOT}/tests" -type f -name '*.sh' -print0 > "${TESTDIR}/sources.list" 2>/dev/null; then
    fail "the walk over ${ROOT}/tests did not complete, so files were left unread"
    finish; exit 1
fi
mapfile -d '' -t sources < "${TESTDIR}/sources.list"
if [[ " ${sources[*]} " != *"/tests/lib/harness.sh "* || " ${sources[*]} " != *"/tests/unit/errexit-ends.sh "* ]]; then
    fail "the walk over ${ROOT}/tests does not hold the harness and this file (${#sources[@]} files): the tree was not read"
    finish; exit 1
fi
scan "${sources[@]}"
if (( scan_rc == 0 )) && [[ -z "${raw}" ]]; then
    pass "${#sources[@]} test sources: none ends ahead of its result line on either shape"
elif (( scan_rc == 1 )) && [[ -n "${report}" ]]; then
    while IFS= read -r finding; do
        # A session that removes a file between the walk and the scan leaves none to read.
        if [[ "${finding}" =~ ^([^:]+):0:\ unparsed:\  && ! -e "${BASH_REMATCH[1]}" ]]; then
            note "left the tree between the walk and the scan" "${BASH_REMATCH[1]}"
        else
            fail "${finding#"${ROOT}/"} -- end the search on \`|| true\` and name the missing anchor, or end the function on \`return 0\`"
        fi
    done <<<"${raw}"
else
    fail "the scanner exited ${scan_rc} over the tree: $(head -c 300 <<<"${raw}")"
fi

# ── A status that decides a skip ─────────────────────────────────────────────
# On a host without the module, or without a tool to ask, the file reaches a skip and its result line. Each block is
# read out of the file and run in a test file of its own, with the reader it calls returning the case's status.
SELINUX_TEST="${ROOT}/tests/integration/selinux.sh"
# drive_status <block> <status>: run <block> with module_loaded and list_permissive returning <status>, then a row,
# and set status_out and status_rc.
drive_status() {
    status_rc=0
    status_out="$(bash -c 'source "$1"
        stub_status="$3"
        module_loaded() { return "${stub_status}"; }
        list_permissive() { return "${stub_status}"; }
        selinux_note() { :; }
        eval "$2"
        pass "the row after it"
        finish' _ "${ROOT}/tests/lib/harness.sh" "$1" "$2" 2>&1)" || status_rc=$?
}
module_block="$(sed -n '/module_loaded || ml=/,/^fi$/p' "${SELINUX_TEST}")"
permissive_block="$(sed -n '/perm_list=.* || pl=/,/^fi$/p' "${SELINUX_TEST}")"
if [[ -z "${module_block}" || -z "${permissive_block}" ]]; then
    fail "the module and the permissive-domain reads are no longer where this reads them in ${SELINUX_TEST}"
else
    for case in "0|the row after it|1 passed, 0 failed, 0 skipped" \
            "1|ai_tools SELinux module not loaded|0 passed, 0 failed, 1 skipped" \
            "2|neither semodule nor seinfo available to detect|0 passed, 0 failed, 1 skipped"; do
        IFS='|' read -r status text counts <<<"${case}"
        drive_status "${module_block}" "${status}"
        if (( status_rc == 0 )) && grep -qF "${text}" <<<"${status_out}" && grep -qF "${counts}" <<<"${status_out}"; then
            pass "the module read at status ${status} reaches '${text}' and the result line"
        else
            fail "the module read at status ${status}: exit ${status_rc}, printed ${status_out}"
        fi
    done
    for case in "0|neither ai_tools_t nor ai_tools_handback_t is marked permissive|2 passed, 0 failed, 0 skipped" \
            "2|neither semanage nor seinfo available|1 passed, 0 failed, 1 skipped"; do
        IFS='|' read -r status text counts <<<"${case}"
        drive_status "${permissive_block}" "${status}"
        if (( status_rc == 0 )) && grep -qF "${text}" <<<"${status_out}" && grep -qF "${counts}" <<<"${status_out}"; then
            pass "the permissive-domain read at status ${status} reaches '${text}' and the result line"
        else
            fail "the permissive-domain read at status ${status}: exit ${status_rc}, printed ${status_out}"
        fi
    done
    drive_status "module_loaded; ml=\$?"$'\n'"${module_block#*$'\n'}" 1
    if (( status_rc == 1 )) && ! grep -q 'skipped' <<<"${status_out}"; then
        pass "control: the same block reading the status after a bare call ends the file ahead of its skip"
    else
        fail "control: the bare form exited ${status_rc} and printed ${status_out}"
    fi
fi

finish
