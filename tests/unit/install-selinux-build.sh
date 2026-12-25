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

# ── A forced compile and the module's sources ────────────────────────────────────────────────
# The real refpolicy Makefile over a copy of one module that compiles alone. Its recipe for an .if writes a stub,
# so what a forced compile must not do shows as a changed source. Each build is read by what it leaves: the sources'
# bytes and modification times, set to a past date here, whether the .pp was written, and whether a line appended
# to tmp/all_interfaces.conf is still there, which is how an intermediate left from another host would be.
section "install-selinux.sh: a forced compile rebuilds the generated files and leaves the sources (unit)"
read_functions devel_present
if ! bash -c 'eval "$1"; devel_present' _ "${functions_text}"; then
    skip "the forced compile" "make or /usr/share/selinux/devel/Makefile is absent (selinux-policy-devel)"
    finish; exit
fi
read_functions warn build_pp
readonly MODULE=ai_tools_tmpmap
readonly POLICY="${TESTDIR}/policy"
readonly STALE_MARK="# a line of another host's interfaces"
readonly SOURCE_TIME='2026-01-02 03:04:05'
mkdir -p "${POLICY}"
# place_sources : write the module's sources into the fixture as the checkout holds them, at the past date.
place_sources() {
    local suffix
    for suffix in te if fc; do
        cp -- "${ROOT}/selinux/policy/${MODULE}.${suffix}" "${POLICY}/"
        touch -d "${SOURCE_TIME}" "${POLICY}/${MODULE}.${suffix}"
    done
}

# run_build <version verdict> [force] : build_pp over the fixture with the module-version reader returning <version
#   verdict>. build_out holds both streams, build_status the exit status, and pp_written `yes` where the .pp was
#   written.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
run_build() {
    local before after
    before="$(stat -c '%i %y' "${POLICY}/${MODULE}.pp" 2>/dev/null || true)"
    build_status=0
    build_out="$(bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        eval "$1"
        C_YEL="" C_RST="" POLICY_DIR="$2" version_verdict="$4"
        require_devel() { :; }; log() { :; }; indented() { cat; }
        ai_tools_selinux_groups__is_compiled_module_loadable() { printf "99 4-21"; return "${version_verdict}"; }
        build_pp "$3.pp" "${@:5}"
    ' _ "${functions_text}" "${POLICY}" "${MODULE}" "$@" 2>&1)" || build_status=$?
    after="$(stat -c '%i %y' "${POLICY}/${MODULE}.pp" 2>/dev/null || true)"
    pp_written=no
    [[ -n "${after}" && "${after}" != "${before}" ]] && pp_written=yes
    return 0
}
# changed_sources : print each source whose bytes or modification time differ from the ones place_sources wrote.
changed_sources() {
    local suffix file
    for suffix in te if fc; do
        file="${MODULE}.${suffix}"
        cmp -s "${ROOT}/selinux/policy/${file}" "${POLICY}/${file}" || printf '%s (content) ' "${file}"
        [[ "$(stat -c '%Y' "${POLICY}/${file}")" == "$(date -d "${SOURCE_TIME}" +%s)" ]] || printf '%s (time) ' "${file}"
    done
}

place_sources
run_build 0
if [[ "${build_status}" -eq 0 && "${pp_written}" == yes && -s "${POLICY}/tmp/all_interfaces.conf" ]]; then
    pass "control: a first build writes the .pp and the interface collection"
else
    fail "control: a first build exited ${build_status}, .pp written: ${pp_written}: ${build_out}"
    finish; exit
fi
run_build 0
if [[ "${build_status}" -eq 0 && "${pp_written}" == no ]]; then
    pass "control: a second build over unchanged sources does not write the .pp"
else
    fail "control: a second build exited ${build_status}, .pp written: ${pp_written}: ${build_out}"
fi

# check_recompile <what> <version verdict> [force] : make the build over fresh sources and a marked interface
#   collection, and read what it left.
check_recompile() {
    local what="$1" changed
    place_sources
    printf '%s\n' "${STALE_MARK}" >> "${POLICY}/tmp/all_interfaces.conf"
    run_build "${@:2}"
    if [[ "${build_status}" -eq 0 && "${pp_written}" == yes ]]; then
        pass "${what}: the .pp was written again"
    else
        fail "${what}: exited ${build_status}, .pp written: ${pp_written}: ${build_out}"
    fi
    if [[ -s "${POLICY}/tmp/all_interfaces.conf" ]] && ! grep -qxF -- "${STALE_MARK}" "${POLICY}/tmp/all_interfaces.conf"; then
        pass "${what}: the interface collection was built again"
    else
        fail "${what}: the interface collection is absent or still holds the line an earlier build left"
    fi
    changed="$(changed_sources)"
    if [[ -z "${changed}" ]]; then
        pass "${what}: each source has the bytes and the modification time it had"
    else
        fail "${what}: changed ${changed}-- the .if reads: $(head -n 2 "${POLICY}/${MODULE}.if")"
    fi
}
check_recompile "force" 0 force
check_recompile "a module version this host does not read" 1
assert_msg MSG-F2V5 "${build_out}" "a module version this host does not read is named"

finish
