#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/install-selinux-build.sh
# Hermetic check of what selinux/install-selinux.sh's compile leaves in the checkout it runs over. The functions are
# read out of the checkout as text (extract_function) and run in a fresh bash over a fixture policy directory,
# as install-selinux-walks.sh runs the walks.
#
# Unprivileged, and reads the checkout alone; skips outside one.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly INSTALLER="${ROOT}/selinux/install-selinux.sh"
section "install-selinux.sh: a compile does not change the owner or the mode of a source (unit)"

if [[ ! -r "${INSTALLER}" ]]; then
    skip "install-selinux.sh build" "not a source checkout (no ${INSTALLER})"
    finish; exit
fi
mktestdir

# read_functions <name>... : set functions_text to the installer's definition of each function, or fail the file
#   where one is not in the form this file reads.
read_functions() {
    local name body
    functions_text=""
    for name in "$@"; do
        body="$(extract_function "${INSTALLER}" "${name}")"
        if [[ -z "${body}" ]]; then
            fail "install-selinux.sh does not define ${name}() in the form this file reads"
            finish; exit 1
        fi
        functions_text+="${body}"$'\n'
    done
}

# ── The owner and the mode of a module's .fc ─────────────────────────────────────────────────
# chown and chmod are recorders that succeed, so a call is seen whichever account runs this file, and the second
# of a pair is reached. The .fc is a regular file for one module and a link for the other.
read_functions build_pp
mkdir -p "${TESTDIR}/handover"
: > "${TESTDIR}/handover/plain.fc"
: > "${TESTDIR}/decoy"
ln -s "${TESTDIR}/decoy" "${TESTDIR}/handover/linked.fc"
# run_handover <module> : build_pp over <module>.pp with make a recorder; calls takes one line for each make, chown
#   and chmod.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
run_handover() {
    : > "${TESTDIR}/calls"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        eval "$1"
        POLICY_DIR="$2/handover" PROJECTS_USER=op calls="$2/calls"
        require_devel() { :; }; log() { :; }; warn() { :; }; indented() { cat; }
        ai_tools_selinux_groups__is_compiled_module_loadable() { return 2; }
        make()  { printf "make\n" >> "${calls}"; }
        chown() { printf "chown %s\n" "${*: -1}" >> "${calls}"; }
        chmod() { printf "chmod %s\n" "${*: -1}" >> "${calls}"; }
        build_pp "$3.pp"
    ' _ "${functions_text}" "${TESTDIR}" "$1" || printf 'build_pp exited %s\n' "$?" >> "${TESTDIR}/calls"
}
for module in plain linked; do
    run_handover "${module}"
    calls="$(<"${TESTDIR}/calls")"
    if [[ "${calls}" == make ]]; then
        pass "the ${module} .fc: the compile ran, and did not call chown or chmod"
    else
        fail "the ${module} .fc: expected one make call and no other, recorded: ${calls//$'\n'/ | }"
    fi
done

finish
