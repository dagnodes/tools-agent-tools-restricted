#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/selinux-skips.sh
# Unit test of the skips integration/selinux.sh decides ahead of its rows: which state each one names,
# and whether the file goes on to its result line.
#
# That file runs as root on an enforcing host, where none of these states holds, so a skip that ended the file or named
# a cause it had not read would show on another host first. Each block is read out of the file as text and run in a test
# file of its own after a passing row, with what it asks stubbed: a file whose other rows passed is where a skip is
# easiest to miss. Runs without root and skips outside a checkout.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SELINUX_TEST="${ROOT}/tests/integration/selinux.sh"
CONFINEMENT_LIB="${ROOT}/src/usr/local/lib/ai-tools/confinement.lib.sh"

section "integration/selinux.sh: each skip reaches the result line (unit)"
if [[ ! -r "${SELINUX_TEST}" || ! -r "${CONFINEMENT_LIB}" ]]; then
    skip "the skips of integration/selinux.sh" "not a source checkout"; finish; exit
fi

# drive_block <strict: 0|1> <stubs> <block>: run <stubs>, a passing row, <block> and a closing row under the harness,
# and set block_out and block_rc.
drive_block() {
    block_rc=0
    # shellcheck disable=SC2016  # the driven shell expands these
    block_out="$(AI_TOOLS_TEST_COLOR=0 AI_TOOLS_TEST_STRICT="$1" bash -c 'source "$1"
        eval "$2"
        pass "a row ahead of it"
        eval "$3"
        pass "the row after it"
        finish' _ "${ROOT}/tests/lib/harness.sh" "$2" "$3" 2>&1)" || block_rc=$?
}
# expect_block <what> <exit-status> <counts> <line>...: PASS where the driven block exited so and printed each.
expect_block() {
    local what="$1" want_rc="$2" line missing=""
    shift 2
    for line in "$@"; do grep -qF -- "${line}" <<<"${block_out}" || missing+=" [${line}]"; done
    if [[ "${block_rc}" == "${want_rc}" && -z "${missing}" ]]; then
        pass "${what}"
    else
        fail "${what}: exit ${block_rc}, want ${want_rc}; absent:${missing:- none}; printed: ${block_out}"
    fi
}

# ── A status a function returns ──────────────────────────────────────────────
module_block="$(sed -n '/module_loaded || ml=/,/^fi$/p' "${SELINUX_TEST}")"
permissive_block="$(sed -n '/^permissive_reader=()$/,/^# (4)/p' "${SELINUX_TEST}")"
if [[ -z "${module_block}" || "${permissive_block}" != *perm_status* ]]; then
    fail "the module and the permissive-domain reads are no longer where this reads them in ${SELINUX_TEST}"
else
    # returning <status>: the stubs of the module read.
    returning() { printf 'module_loaded() { return %s; }; selinux_note() { :; }' "$1"; }
    drive_block 0 "$(returning 0)" "${module_block}"
    expect_block "a loaded module lets the file go on (control)" 0 "2 passed, 0 failed, 0 skipped"
    drive_block 0 "$(returning 1)" "${module_block}"
    expect_block "a module that is not loaded is a skip with the result line" 0 "1 passed, 0 failed, 1 skipped" \
        "ai_tools SELinux module not loaded"
    drive_block 0 "$(returning 2)" "${module_block}"
    expect_block "a host with no tool to ask is a skip of its own" 0 "1 passed, 0 failed, 1 skipped" \
        "neither semodule nor seinfo available to detect"
    drive_block 0 "$(returning 1)" "module_loaded; ml=\$?"$'\n'"${module_block#*$'\n'}"
    if (( block_rc == 1 )) && ! grep -q 'skipped' <<<"${block_out}"; then
        pass "control: the same block with the status read after a bare call ends ahead of its skip"
    else
        fail "control: the bare form exited ${block_rc} and printed ${block_out}"
    fi

    # The row passes where the listing holds neither domain, so each way a listing is not made has to miss that branch.
    drive_block 0 'semanage() { echo "Builtin Permissive Types"; echo other_t; }' "${permissive_block}"
    expect_block "a listing without the domains passes its row (control)" 0 "3 passed, 0 failed, 0 skipped"
    drive_block 0 'semanage() { echo ai_tools_t; }' "${permissive_block}"
    expect_block "a listing with a domain fails it (control)" 1 "2 passed, 1 failed, 0 skipped" "is permissive"
    drive_block 0 'command() { return 1; }' "${permissive_block}"
    expect_block "a host with no tool to list permissive types is a skip" 0 "2 passed, 0 failed, 1 skipped" \
        "neither semanage nor seinfo available"
    for case in "1|1 and no output|:" "1|1 after a part of the list|echo other_t" "2|2, the tool's own|:"; do
        IFS='|' read -r status what body <<<"${case}"
        drive_block 0 "semanage() { ${body}; echo 'cannot read the policy store' >&2; return ${status}; }" "${permissive_block}"
        expect_block "a listing that exits ${what}, is a failure with its status" 1 "2 passed, 1 failed, 0 skipped" \
            "could not be listed: semanage permissive -l exited ${status}"
    done
fi

# ── The session-context section's guard ──────────────────────────────────────
# The probe and the chain up to its last branch, closed here with a row in place of the section.
guard_block="$(sed -n '/^ctx_probe_status=0$/,/^else$/p' "${SELINUX_TEST}")"
guard_block="${guard_block//\/usr\/local\/lib\/ai-tools\/confinement.lib.sh/"${CONFINEMENT_LIB}"}"$'\n'"pass 'the section runs'"$'\nfi'
if [[ "${guard_block}" != *"show-environment"*"skip_required"* ]]; then
    fail "the session-context guard is no longer where this reads it in ${SELINUX_TEST}"
else
    # answering <body>: a host that meets every other condition, with the account's query answered by <body>.
    answering() {
        printf '%s\n' 'mode=Enforcing ctx_capability=1 ctx_manager_pid=1 ctx_manager_domain=unconfined_t' \
            'module_loaded() { return 0; }' "ctx_as_account() { echo SESSION_VALUE=of-the-environment; $1; }"
    }
    REFUSAL='Failed to connect to bus: Permission denied'
    drive_block 1 "$(answering 'return 0')" "${guard_block}"
    expect_block "a bus that answers runs the section (control)" 0 "3 passed, 0 failed, 0 skipped" "the section runs"
    failing="$(answering "echo '${REFUSAL}' >&2; echo 'a second line' >&2; return 37")"
    TEXT="systemctl --user show-environment as ${SANDBOX_USER} exited 37: ${REFUSAL}"
    drive_block 0 "${failing}" "${guard_block}"
    expect_block "a bus that refuses is a skip in a lenient run, with the status and the first line of the error" 0 \
        "2 passed, 0 failed, 1 skipped" "SKIP  a session unit under a named context  (${TEXT})"
    drive_block 1 "${failing}" "${guard_block}"
    expect_block "the same state fails a strict run whose other rows passed" 1 \
        "2 passed, 1 failed, 0 skipped" "FAIL  a session unit under a named context: ${TEXT} (AI_TOOLS_TEST_STRICT=1"
    if grep -qE 'of-the-environment|a second line' <<<"${block_out}"; then
        fail "the report holds more than the first line of the error: ${block_out}"
    else
        pass "neither the manager's environment nor a second line of the error is printed"
    fi
    drive_block 0 "$(answering 'return 1')" "${guard_block}"
    expect_block "a probe that fails without a word says so" 0 "2 passed, 0 failed, 1 skipped" \
        "as ${SANDBOX_USER} exited 1: it wrote no line to stderr"
fi

finish
