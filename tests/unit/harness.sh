#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/harness.sh
# Unit test of the harness's own readers (tests/lib/harness.sh), each in the direction that would let a row pass
# without its measurement: a probe of what the sandbox account may do, a command it must be refused, the control
# a boundary file opens with, and the function a test reads out of a program as text.
#
# Each case is a small test of its own, run in a shell of its own, so what is asserted is what a run of the suite reads:
# the result lines, the summary's counts and the exit status. Its text is handed to that shell as an argument: root runs
# it, and a file in the testdir is one more path to hold (tests.rule.md, ref-section-j9n3). `runuser` is a shell
# function there that answers by the probed path's name and otherwise runs the command as the caller, so the cases need
# neither root nor the account. A row that a caller of either identity must read as denied names a path
# that does not exist, since root writes whatever the mode says.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

HARNESS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
mktestdir

# The account switch each case runs under.
# shellcheck disable=SC2016  # the case's shell expands these
STUBS='runuser() {
    local path="${*: -1}"
    case "${path}" in
        *switch-exits-*) return "${path##*-}" ;;
        *odd-word*)      printf perhaps; return 0 ;;
        *late-status*)   printf denied; return 1 ;;
    esac
    shift 3     # -u <account> --
    "$@"
}
id() { if [[ "$*" == "-u ${SANDBOX_USER}" ]]; then printf "%s\n" "${EUID}"; else command id "$@"; fi; }'
# run_case <body>: run <body> as a test under the stubbed account switch, and set case_out and case_rc. The result words
# are read uncoloured, whatever the run this file is part of prints.
run_case() {
    case_rc=0
    # shellcheck disable=SC2016  # the case's shell expands these
    case_out="$(AI_TOOLS_TEST_COLOR=0 FIXTURES="${TESTDIR}" bash -c 'source "$1"; eval "$2"; eval "$3"; finish' \
        "${BASH_SOURCE[0]}" "${HARNESS}" "${STUBS}" "$1" 2>&1)" || case_rc=$?
}
# expect_case <what> <exit-status> <counts> [<line>...]: PASS where the case exited so, printed the counts and holds
# each line.
expect_case() {
    local what="$1" want_rc="$2" counts="$3" line missing=""
    shift 3
    for line in "${counts}" "$@"; do
        grep -qF -- "${line}" <<<"${case_out}" || missing+=" [${line}]"
    done
    if [[ "${case_rc}" == "${want_rc}" && -z "${missing}" ]]; then
        pass "${what}"
    else
        fail "${what}: exit ${case_rc}, want ${want_rc}; absent:${missing:- none}; printed: ${case_out}"
    fi
}

section "harness: a probe of the account's access reads the child's own verdict (unit)"

: > "${TESTDIR}/writable"
run_case 'assert_agent_access denied w "${FIXTURES}/absent" "cannot write it" "can write it"
assert_agent_access granted w "${FIXTURES}/writable" "can write it" "cannot write it"'
expect_case "a denied and a granted probe that ran each pass (control)" 0 "2 passed, 0 failed, 0 skipped"

run_case 'assert_agent_access denied w "${FIXTURES}/writable" "cannot write it" "can write it -- the state the row guards against"'
expect_case "a path the account can write fails a row that expects a denial, with the row's own text" 1 \
    "0 passed, 1 failed, 0 skipped" "FAIL  can write it -- the state the row guards against"

# Each outcome without a verdict, between two probes that ran, for a row expecting a denial and one expecting a grant.
for fault in "switch-exits-1|status 1, printed ''" "switch-exits-126|status 126, printed ''" \
        "switch-exits-127|status 127, printed ''" "odd-word|status 0, printed 'perhaps'" \
        "late-status|status 1, printed 'denied'"; do
    path="${TESTDIR}/${fault%%|*}"
    run_case 'assert_agent_access denied w "${FIXTURES}/absent" "before" "can write it"
assert_agent_access denied w "${FIXTURES}/'"${fault%%|*}"'" "cannot write it" "can write it"
assert_agent_access granted x "${FIXTURES}/'"${fault%%|*}"'" "can execute it" "cannot execute it"
assert_agent_access denied w "${FIXTURES}/absent" "after" "can write it"'
    expect_case "a probe with ${fault##*|} is a failure naming the path and the status, for either expectation" 1 \
        "2 passed, 2 failed, 0 skipped" \
        "FAIL  not measured: test -w ${path} as ${SANDBOX_USER} gave no verdict (${fault##*|})" \
        "FAIL  not measured: test -x ${path} as ${SANDBOX_USER} gave no verdict (${fault##*|})"
done

run_case 'closed=1
for path in absent switch-exits-126 absent; do
    check_agent_access denied w "${FIXTURES}/${path}" "can write ${path}" || closed=0
done
if (( closed )); then pass "cannot write any of them"; fi'
expect_case "one path of a loop that was not measured fails the row over the loop" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  not measured: test -w ${TESTDIR}/switch-exits-126"

# The execute permission is read on a directory, which a noexec mount does not refuse, and on a program of the host's.
mkdir "${TESTDIR}/entered"; chmod 0755 "${TESTDIR}/entered"
for path in "${TESTDIR}/entered" /usr/bin/true; do
    run_case "assert_agent_access denied x '${path}' 'cannot reach it' 'can reach it -- the state the row guards against'"
    expect_case "${path##*/}, which the account can execute, fails a row that expects a denial, with the row's own text" 1 \
        "0 passed, 1 failed, 0 skipped" "FAIL  can reach it -- the state the row guards against"
done

section "harness: a command the account must be refused passes on the refusal's own text (unit)"

# The texts are journalctl's: a rotation refused at the connection, one refused at the call (Fedora 44), and what each
# step prints where journald does not answer. The row's pattern is read from the file that uses it.
REFUSED='Failed to connect to Varlink socket: Permission denied'
REFUSED_CALL='Failed to issue io.systemd.Journal.Rotate() varlink call: Permission denied'
UNANSWERED='Failed to connect to Varlink socket: Connection refused'
UNANSWERED_CALL='Failed to issue io.systemd.Journal.Rotate() varlink call: Connection reset by peer'
ROTATE_REFUSAL="$(sed -n "s/^ *assert_agent_refused '\(.*varlink call.*\)' .*/\1/p" "${HARNESS%/lib/*}/boundary/access.sh")"
if [[ -z "${ROTATE_REFUSAL}" ]]; then
    fail "the rotation's refusal is not read from boundary/access.sh, so no case below holds its pattern"
    ROTATE_REFUSAL='no pattern read'    # an empty one matches every text
fi
ROW="assert_agent_refused '${ROTATE_REFUSAL}' 'the verb is refused' 'the agent can run the verb'"
# run_refusal_case <stub-body>: the row over a command `verb` with that body, exported to the account's shell.
run_refusal_case() { run_case "verb() { $1; }; export -f verb"$'\n'"${ROW} verb --rotate"; }

run_refusal_case "echo '${REFUSED}' >&2; return 1"
expect_case "a command that exits 1 with the refusal passes (control)" 0 "1 passed, 0 failed, 0 skipped"
run_refusal_case "echo '${REFUSED_CALL}' >&2; return 1"
expect_case "a call refused over an open connection passes as well" 0 "1 passed, 0 failed, 0 skipped"
run_refusal_case "echo '${UNANSWERED_CALL}' >&2; return 1"
expect_case "a call that was not answered is not measured" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  not measured: 'verb --rotate' as ${SANDBOX_USER} exited 1 without a refusal of access: ${UNANSWERED_CALL}"
run_refusal_case "echo '${UNANSWERED}' >&2; return 1"
expect_case "the same exit with a connection error is not measured, and prints the status and the text" 1 \
    "0 passed, 1 failed, 0 skipped" \
    "FAIL  not measured: 'verb --rotate' as ${SANDBOX_USER} exited 1 without a refusal of access: ${UNANSWERED}"
run_refusal_case "return 0"
expect_case "a command that succeeds fails the row with the row's own text" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  the agent can run the verb"
run_refusal_case "echo '${REFUSED}' >&2; return 0"
expect_case "a command that prints the refusal and exits 0 fails the row as well" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  the agent can run the verb"
run_case "${ROW} ai-tools-test-absent-command"
expect_case "a command that is not installed is not measured" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  not measured: 'ai-tools-test-absent-command' as ${SANDBOX_USER} exited 127 without a refusal of access"
run_case "runuser() { printf 'exited 1\n${REFUSED}'; return 1; }"$'\n'"${ROW} verb"
expect_case "an account switch that failed is not measured, whatever it printed" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  not measured: 'verb' as ${SANDBOX_USER} did not report its exit (runuser status 1)"

section "harness: a boundary file proves the account switch ahead of its first probe (unit)"

run_case 'require_account_switch "the fixture"
pass "a row after the control"'
expect_case "a switch that answers lets the file go on (control)" 0 "1 passed, 0 failed, 0 skipped"

for status in 1 126 127; do
    run_case 'runuser() { return '"${status}"'; }
require_account_switch "the fixture"
pass "a row after the control"'
    expect_case "a switch at status ${status} ends the file with one failure and no row credited" 1 \
        "0 passed, 1 failed, 0 skipped" \
        "FAIL  control: runuser did not run a command as ${SANDBOX_USER} (status ${status}, printed ''), so the fixture is not probed"
done
run_case 'runuser() { printf "switched to 4294967294"; }
require_account_switch "the fixture"
pass "a row after the control"'
expect_case "a command that ran as another account ends the file the same way" 1 "0 passed, 1 failed, 0 skipped" \
    "FAIL  control: runuser did not run a command as ${SANDBOX_USER} (status 0"

section "harness: a function is read out of a program whole and alone (unit)"

# Each form a program here writes a definition in, with top-level text and another function between them. The multi-line
# one holds a `}` at column 0 that does not end it, in a here-document.
PROGRAM="${TESTDIR}/program.sh"
cat > "${PROGRAM}" <<'TEXT'
#!/usr/bin/env bash
one_line() { printf '%s\n' "${1:-}}"; }  # a closing brace in the text of it
first_setting=1
aligned()  { printf 'aligned\n'; }
between() {
    printf 'between\n'
}
second_setting=2
spread() {   # a comment on the opening line
    cat <<LIST
}
LIST
    { printf 'spread\n'; }
}
third_setting=3
TEXT
# expect_function <what> <name> <text>: PASS where extract_function prints exactly <text> for <name>.
expect_function() {
    local got
    got="$(extract_function "${PROGRAM}" "$2")"
    if [[ "${got}" == "$3" ]]; then pass "$1"; else fail "$1: extracted ${got}"; fi
}
expect_function "a definition on one line ends on that line, past a brace its text quotes" one_line \
    'one_line() { printf '"'%s\\n'"' "${1:-}}"; }'
expect_function "a definition with aligned spaces ahead of its brace is read" aligned "aligned()  { printf 'aligned\\n'; }"
expect_function "a definition over several lines ends at its own brace, past one in a here-document" spread \
    "$(sed -n '/^spread() {/,/^    { printf/p' "${PROGRAM}")"$'\n}'
if absent="$(extract_function "${PROGRAM}" first_setting)" && [[ -z "${absent}" ]]; then
    pass "a name the program does not define as a function prints nothing and returns 0"
else
    fail "an absent name: ${absent}"
fi

# The two that run are the harness's own, so what the case evals is the checkout's text. The case's shell holds them
# already, so it drops them ahead of the eval.
run_case "read_functions both '${HARNESS}' is_listed perm
unset -f is_listed perm
eval \"\${both}\"
if is_listed b a b && [[ \"\$(perm /)\" =~ ^[0-7]+\$ ]]; then pass 'the two run'; fi"
expect_case "two functions read together run (control)" 0 "1 passed, 0 failed, 0 skipped"
run_case "if read_functions both '${HARNESS}' renamed is_listed; then pass 'a row over the two'; fi
if [[ -z \"\${both}\" ]]; then pass 'no part of the text is left'; fi"
expect_case "an absent name beside a present one is a failure that names it, and leaves no text to run" 1 \
    "1 passed, 1 failed, 0 skipped" "FAIL  ${HARNESS} does not define renamed()" "PASS  no part of the text is left"

finish
