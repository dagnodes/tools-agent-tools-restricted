#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/live-flows.sh
# Unit test of the parts of tests/manual/verify-live-flows.sh a healthy host does not show: a registry that lost a byte,
# a cleanup whose unclaim did not succeed, a root step whose fixture was not made or that stopped on the way,
# and a trail that was not read back.
#
# That script runs as the operator, over the operator's own registry, and run.sh does not dispatch it, so a fault
# in how it reads a result stands until a host fails under it. The functions are read out of the script as text and run
# over a dummy registry and workspace in the testdir, with the CLI a shell function; the registry's readers are
# the checkout's own. Runs without root and skips outside a checkout.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIVE_FLOWS="${ROOT}/tests/manual/verify-live-flows.sh"
CONF_LIB="${ROOT}/src/usr/local/lib/ai-tools/conf.lib.sh"

section "verify-live-flows.sh: the registry's bytes and the cleanup's outcome (unit)"
if [[ ! -r "${LIVE_FLOWS}" || ! -r "${CONF_LIB}" ]]; then
    skip "the live flows' own readings" "not a source checkout"; finish; exit
fi
mktestdir
read_functions live_text "${LIVE_FLOWS}" note safe_rm registry_state read_registry_bytes check_registry_unchanged cleanup \
    make_hook_fixture || { finish; exit 1; }

REGISTRY="${TESTDIR}/project-registry"
# run_live <body>: run <body> in a shell holding the script's functions, its options and its globals over the dummy
# registry, with pass and fail printing their word, and set live_out and live_rc.
run_live() {
    live_rc=0
    live_out="$(REGISTRY="${REGISTRY}" WORKSPACE="${TESTDIR}/workspace" "${BASH}" -c 'set -uo pipefail
        source "$1"; eval "$2"
        C_D="" C_0="" KEEP=false MY_GROUP=op CLI=stub_cli
        PROJ="${WORKSPACE}/project" COPY="${WORKSPACE}/project-copy" OUTSIDE="${WORKSPACE}/hardlink-target"
        registry_path() { printf "%s" "${REGISTRY}"; }
        pass() { printf "PASS %s\n" "$*"; }; fail() { printf "FAIL %s\n" "$*"; }
        eval "$3"' _ "${CONF_LIB}" "${live_text}" "$1" 2>&1)" || live_rc=$?
}
# write_registry <line>...: the dummy registry in the current grammar.
write_registry() { printf '%s\n' '# ai-tools-project-registry-format: 1.0' "$@" > "${REGISTRY}"; }

# ── The registry after a round trip ──────────────────────────────────────────
# expect_comparison <what> <change> <line>: PASS where the row reads <line> after <change> ran between the two reads.
expect_comparison() {
    write_registry "@ ${TESTDIR}/workspace/project" "@ ${TESTDIR}/other"
    run_live 'before="$(read_registry_bytes)" || before=""
        '"$2"'
        check_registry_unchanged "${before}"'
    if grep -qF -- "$3" <<<"${live_out}"; then pass "$1"; else fail "$1: ${live_out}"; fi
}
expect_comparison "a registry left as it was reads byte-identical (control)" ':' "PASS the round trip left the allowlist byte-identical"
expect_comparison "a registry that lost its final line feed reads as changed" 'truncate -s -1 "${REGISTRY}"' \
    "FAIL the round trip changed the allowlist"
expect_comparison "a registry that gained a blank last line reads as changed" 'echo >> "${REGISTRY}"' \
    "FAIL the round trip changed the allowlist"
expect_comparison "a registry that cannot be read after the round trip is not compared" 'rm -f "${REGISTRY}"' \
    "FAIL the allowlist was not read on both sides"
expect_comparison "a registry that could not be read ahead of it is not compared" 'before=""' \
    "FAIL the allowlist was not read on both sides"

# ── The cleanup ──────────────────────────────────────────────────────────────
# run_cleanup <stub_cli-body> <status>: the script's EXIT trap over a workspace it built, after a run that exits
# <status>; stub_cli stands in for the CLI's unclaim.
run_cleanup() {
    rm -rf "${TESTDIR}/workspace"
    mkdir -p "${TESTDIR}/workspace/project/src"; : > "${TESTDIR}/workspace/hardlink-target"
    run_live 'stub_cli() { echo "asked: $*"; '"$1"'; }
        trap cleanup EXIT
        exit '"$2"
}
# expect_cleanup <what> <exit-status> <project: kept|removed> <line>...
expect_cleanup() {
    local what="$1" want_rc="$2" want_project="$3" project=removed line missing=""
    shift 3
    [[ ! -d "${TESTDIR}/workspace/project" ]] || project=kept
    for line in "$@"; do grep -qF -- "${line}" <<<"${live_out}" || missing+=" [${line}]"; done
    if [[ "${live_rc}" == "${want_rc}" && "${project}" == "${want_project}" && -z "${missing}" ]]; then
        pass "${what}"
    else
        fail "${what}: exit ${live_rc}, project ${project}; absent:${missing:- none}; printed: ${live_out}"
    fi
}
UNCLAIM="ai-tools projects unclaim -y --group op ${TESTDIR}/workspace/project"

write_registry
run_cleanup 'return 1' 0
expect_cleanup "a project no line names is removed with no unclaim, and no registry entry is said to be removed" 0 removed \
    "removed ${TESTDIR}/workspace"
if grep -qE 'asked:|registry entries' <<<"${live_out}"; then
    fail "the cleanup of an unregistered project: ${live_out}"
else
    pass "that cleanup does not call the CLI or name the registry"
fi
for sign in @ %; do
    write_registry "${sign} ${TESTDIR}/workspace/project"
    run_cleanup 'return 0' 0
    expect_cleanup "a project under a '${sign}' line is unclaimed and removed" 0 removed \
        "removed ${TESTDIR}/workspace and the registry entries for it"
    run_cleanup 'echo "the reason" >&2; return 1' 0
    expect_cleanup "an unclaim that fails under a '${sign}' line keeps the project, prints the command and fails the run" \
        1 kept "the reason" "re-run it by hand: ${UNCLAIM}" "left ${TESTDIR}/workspace in place"
done
if grep -q 'removed' <<<"${live_out}"; then
    fail "a failed unclaim is reported beside a removal: ${live_out}"
else
    pass "a failed unclaim does not say an entry or the workspace was removed"
fi
run_cleanup 'return 1' 3
expect_cleanup "a run that had failed keeps its own status" 3 kept
printf '%s\n' '# ai-tools-project-registry-format: 1.0' 'not a line of the grammar' > "${REGISTRY}"
run_cleanup 'return 0' 0
expect_cleanup "a registry that does not validate is reported, and is not read as holding no entry" 1 kept \
    "the allowlist does not validate, so whether ${TESTDIR}/workspace/project is registered is not known" \
    "re-run it by hand: ${UNCLAIM}"

# ── The root step of the hook section ────────────────────────────────────────
# Section 2c's text runs whole, with sudo a function that records its arguments, creates the first file the real step
# does, and prints the case's verdicts. A sudo that is called over a fixture that was not made is the defect.
section "verify-live-flows.sh: the hook step starts over its own fixture and is held to its end (unit)"
hook_section="$(sed -n '/^if ! ai_tools_conf__has_allowlist_entry /,/^# ── 3b\./p' "${LIVE_FLOWS}")"
hook_section="${hook_section%$'\n'*}"
# run_hook_section <stubs> [<step-status>]: the section over a registered project, after <stubs>.
run_hook_section() {
    rm -rf "${TESTDIR}/workspace"; mkdir -p "${TESTDIR}/workspace/project"
    write_registry "@ ${TESTDIR}/workspace/project"
    run_live 'ME=op MY_GROUP="$(id -gn)" SANDBOX_GROUP=ai-tools
        sudo_why() { :; }; skip() { printf "SKIP %s\n" "$*"; }
        sudo() { cat >/dev/null; printf "sudo called over %s\n" "$4" >&2; printf "PASS\tthe first verdict\n"; return '"${2:-0}"'; }
        '"$1"'
        eval '"$(printf '%q' "${hook_section}")"
}
if [[ "${hook_section}" != *"make_hook_fixture"*"sudo bash -s"* ]]; then
    fail "the hook section is no longer where this reads it in ${LIVE_FLOWS}"
else
    run_hook_section ':'
    fixture="$(sed -n 's/^sudo called over //p' <<<"${live_out}")"
    if [[ "${fixture}" == "${TESTDIR}/workspace/project/.ai-tools-test-manual-hooks-"* ]] \
            && grep -qx 'PASS the first verdict' <<<"${live_out}" && ! grep -q '^FAIL' <<<"${live_out}"; then
        pass "the step starts over a fixture under the project, and its verdicts are taken (control)"
    else
        fail "the control run of the hook section: ${live_out}"
    fi
    if [[ "$(stat -c '%u %a' "${fixture}/.env.socket/inner" 2>/dev/null)" =~ ^"${EUID}"\ [0-7]?750$ ]]; then
        pass "the secret-named directory is there ahead of the step, the runner's own, so the cleanup removes it"
    else
        fail "the secret-named directory reads '$(stat -c '%u %a' "${fixture}/.env.socket/inner" 2>&1)'"
    fi
    for case in "mktemp fails|mktemp() { return 1; }" "mktemp names a path outside the project|mktemp() { printf /tmp; }" \
            "a directory of it cannot be made|mkdir() { return 1; }" "its group cannot be set|chgrp() { return 1; }"; do
        run_hook_section "${case#*|}"
        if ! grep -q 'sudo called' <<<"${live_out}" && grep -q '^FAIL the hook fixture could not be made' <<<"${live_out}"; then
            pass "where ${case%%|*}, the section fails and the root step is not started"
        else
            fail "where ${case%%|*}: ${live_out}"
        fi
    done
    run_hook_section ':' 1
    if grep -qx 'PASS the first verdict' <<<"${live_out}" \
            && grep -qF 'FAIL the hook step did not run to its end (sudo rc=1, 1 verdict(s) printed)' <<<"${live_out}"; then
        pass "a step that stops after its first verdict fails the run"
    else
        fail "a step that stopped on the way: ${live_out}"
    fi
fi

# ── The tool-call record, read back ──────────────────────────────────────────
# The root step's own text for it, with the journal's reader and logger shell functions. A session running beside
# the script leaves calls of its own in the window the second query reads.
section "verify-live-flows.sh: the record's fields are read from its own event (unit)"
record_step="$(sed -n '/^if ! command -v journalctl/,/^fi$/p' "${LIVE_FLOWS}")"
# expect_record <what> <export> <logger --help body> <line>...: PASS where the step prints exactly these verdicts
# after the first, which reads the record's own line.
expect_record() {
    local what="$1" events="$2" help="$3" got want
    shift 3
    want="$(printf '%s\n' "PASS PostToolUse records a Bash call as its leading words + argument count" "$@")"
    # shellcheck disable=SC2016  # the driven shell expands these
    got="$(EVENTS="${events}" bash -c 'set -uo pipefail
        SBX=root HOOK=hook; sleep() { :; }; as_agent() { cat >/dev/null; }
        say() { printf "%s %s\n" "$1" "${2%% (*}"; }
        check() { local d="$1"; shift; if "$@"; then say PASS "${d}"; else say FAIL "${d}"; fi; }
        journalctl() {
            local marker="cwd=/tmp/record-probe-$$"
            case "$*" in
                --sync) ;;
                *"-o export"*) [[ "${EVENTS}" != unread ]] || return 1; printf "%b" "${EVENTS//MARKER/${marker}}" ;;
                *) printf "cmd=\"cat >\" argc=4 %s\n" "${marker}" ;;
            esac
        }
        eval "logger() { $1; }"; eval "$2"' _ "${help}" "${record_step}" 2>&1)" || true
    if [[ "${got}" == "${want}" ]]; then pass "${what}"; else fail "${what}: printed ${got}"; fi
}
if [[ "${record_step}" != *REC_EVENT* ]]; then
    fail "the tool-call record's step is no longer where this reads it in ${LIVE_FLOWS}"
else
    FIELDS='AI_TOOLS_TOOL=Bash\nAI_TOOLS_ARGC=4\n'
    BOUND="PASS a here-doc body never reaches the trail"
    expect_record "the marked event carries its fields (control)" "MESSAGE=x MARKER\n${FIELDS}" 'echo --journald' \
        "${BOUND}" "PASS the record carries native journald fields"
    expect_record "another session's fields are not read as the record's" "MESSAGE=x MARKER\n\nMESSAGE=other\n${FIELDS}" \
        'echo --journald' "${BOUND}" "FAIL the record carries no AI_TOOLS_* journal fields"
    expect_record "a logger without the option is a skip" "MESSAGE=x MARKER\n" 'echo usage' \
        "${BOUND}" "SKIP structured record fields"
    expect_record "a logger whose help did not read is a failure" "MESSAGE=x MARKER\n" 'return 1' \
        "${BOUND}" "FAIL the record carries no AI_TOOLS_* journal fields, and logger --help could not be read for the reason"
    for case in "that failed|unread" "without the record's event|MESSAGE=other\n${FIELDS}"; do
        expect_record "an export ${case%%|*} passes neither row" "${case#*|}" 'echo --journald' \
            "FAIL the trail's export does not hold the record, so the here-doc body is not searched for" \
            "FAIL the record carries no AI_TOOLS_* journal fields"
    done
fi

finish
