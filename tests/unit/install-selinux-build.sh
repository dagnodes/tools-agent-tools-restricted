#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/install-selinux-build.sh
# Hermetic check of what selinux/install-selinux.sh's compile leaves in the checkout it runs over, and of the stage
# that reads the set of modules to compile. The functions are read out of the checkout as text (extract_function)
# and run in a fresh bash over a fixture policy directory, as install-selinux-walks.sh runs the walks.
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
# The fixture rule (tests.rule.md, ref-section-j9n3) ahead of the first entry: under root this file runs a script it
# writes in the testdir, and make over files there.
umask 077
testdir_unprotected="$(find_unprotected_path_component "${TESTDIR}" 0 "${PROJECTS_UID}")"
if [[ -z "${testdir_unprotected}" ]] && ! clear_default_acl "${TESTDIR}"; then
    testdir_unprotected="${TESTDIR} (its default ACL could not be removed or read)"
fi
if [[ -n "${testdir_unprotected}" ]]; then
    fail "the testdir: another account could replace or write an entry in ${testdir_unprotected}, so no fixture is written there"
    finish; exit 1
fi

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
# of a pair is reached. The .fc is a regular file for one module and a link for the other, and each is compiled in each
# way build_pp reaches make: plainly, by `force`, and over a .pp of a module version this host does not read.
read_functions build_pp
mkdir -p "${TESTDIR}/handover"
: > "${TESTDIR}/handover/plain.fc"
: > "${TESTDIR}/decoy"
ln -s "${TESTDIR}/decoy" "${TESTDIR}/handover/linked.fc"
# run_handover <module> <version verdict> [force] : build_pp over <module>.pp, which exists, with make a recorder
#   and the module-version reader returning <version verdict>; calls takes one line for each make, chown and chmod,
#   and one for the warning a version this host does not read gets.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
run_handover() {
    : > "${TESTDIR}/calls"
    : > "${TESTDIR}/handover/$1.pp"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        eval "$1"
        POLICY_DIR="$2/handover" PROJECTS_USER=op calls="$2/calls" version_verdict="$4"
        require_devel() { :; }; log() { :; }; indented() { cat; }
        warn() { printf "warn %s\n" "$1" >> "${calls}"; }
        ai_tools_selinux_groups__is_compiled_module_loadable() { return "${version_verdict}"; }
        make()  { printf "make\n" >> "${calls}"; }
        chown() { printf "chown %s\n" "${*: -1}" >> "${calls}"; }
        chmod() { printf "chmod %s\n" "${*: -1}" >> "${calls}"; }
        build_pp "$3.pp" ${5:+"$5"}
    ' _ "${functions_text}" "${TESTDIR}" "$@" || printf 'build_pp exited %s\n' "$?" >> "${TESTDIR}/calls"
}
while IFS='|' read -r way verdict how expected; do
    for module in plain linked; do
        run_handover "${module}" "${verdict}" ${how:+"${how}"}
        calls="$(<"${TESTDIR}/calls")"
        if [[ "${calls//$'\n'/ }" == "${expected}" ]]; then
            pass "${way}, the ${module} .fc: the compile ran, and did not call chown or chmod"
        else
            fail "${way}, the ${module} .fc: expected '${expected}' and no other call, recorded: ${calls//$'\n'/ | }"
        fi
    done
done <<'WAYS'
a plain compile|0||make
a forced compile|0|force|make
a module version this host does not read|1||warn MSG-F2V5 make
WAYS

# ── The stage over the derivation of the shipped set ─────────────────────────────────────────
# The real _shipped_modules and die over a fixture shipped-modules.sh, with the compile and install recorded.
# A derivation that fails after it printed a name is the case: its message is printed whether or not the stage goes
# on, so the rows read the exit status and the recorders.
section "install-selinux.sh: the stage ends where the shipped set cannot be derived (unit)"
read_functions die _list _shipped_modules stage_shipped_modules
mkdir -p "${TESTDIR}/stage"
# run_stage <derivation> : stage_shipped_modules over a shipped-modules.sh holding <derivation>. stage_out holds both
#   streams, stage_status the exit status, and calls one line for each compile and each installed file.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
run_stage() {
    printf '%s\n' "$1" > "${TESTDIR}/stage/shipped-modules.sh"
    : > "${TESTDIR}/calls"
    stage_status=0
    stage_out="$(bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        eval "$1"
        C_RED="" C_RST="" POLICY_DIR="$2/stage" calls="$2/calls"
        AI_TOOLS_SELINUX_GROUPS__PACKAGE_DIR="$2/packages" AI_TOOLS_INSTALL_SELINUX__INTERFACE_PATH="$2/include/ai_tools.if"
        ok() { :; }
        ensure_pp() { printf "compile %s\n" "$1" >> "${calls}"; }
        install()   { printf "install %s\n" "${*: -1}" >> "${calls}"; }
        stage_shipped_modules
    ' _ "${functions_text}" "${TESTDIR}" 2>&1)" || stage_status=$?
    calls="$(<"${TESTDIR}/calls")"
}
run_stage $'printf "ai_tools\\nai_tools_acme\\n"'
expected="compile ai_tools.pp
compile ai_tools_acme.pp
install ${TESTDIR}/packages
install ${TESTDIR}/packages/ai_tools.pp
install ${TESTDIR}/packages/ai_tools_acme.pp
install ${TESTDIR}/include/ai_tools.if"
if [[ "${stage_status}" -eq 0 && "${calls}" == "${expected}" ]]; then
    pass "control: a derivation that exits 0 has each module compiled and staged, and the interface staged"
else
    fail "control: the stage exited ${stage_status} and recorded: ${calls//$'\n'/ | }: ${stage_out}"
fi
run_stage $'printf "ai_tools\\n"\nexit 1'
if [[ "${stage_status}" -ne 0 && -z "${calls}" ]]; then
    pass "a derivation that prints a name and exits 1 ends the stage with no module compiled and no file staged"
else
    fail "a derivation that failed: the stage exited ${stage_status} and recorded: ${calls//$'\n'/ | }"
fi
if [[ "$(grep -c '^MSG-' <<<"${stage_out}")" -eq 1 ]]; then
    assert_msg MSG-E2A4 "${stage_out}" "a derivation that failed is named"
else
    fail "a derivation that failed printed other than one coded message: ${stage_out}"
fi
run_stage ':'
assert_msg MSG-Q3Q6 "${stage_out}" "control: an empty set is refused under its own code"
if [[ "${stage_status}" -ne 0 && -z "${calls}" ]]; then
    pass "control: an empty set ends the stage with no module compiled and no file staged"
else
    fail "control: an empty set: the stage exited ${stage_status} and recorded: ${calls//$'\n'/ | }"
fi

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
elif grep -qE 'semodule_package: +Failed to mmap .*Permission denied$' <<<"${build_out}"; then
    # semodule_package maps the files it packs, which a confined session may do under /tmp with the tmpmap group alone.
    skip "the forced compile" "this session may not map a file under /tmp (the tmpmap SELinux group is off)"
    finish; exit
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
