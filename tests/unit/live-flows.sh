#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/live-flows.sh
# Unit test of the parts of tests/manual/verify-live-flows.sh a healthy host does not show: a registry that lost a byte,
# and a cleanup whose unclaim did not succeed.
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
    || { finish; exit 1; }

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

finish
