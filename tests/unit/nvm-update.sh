#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/nvm-update.sh
# Drives the updater's own functions (nvm-update.sh), read out of the checkout as text: the script runs main on its last
# line and cannot be sourced. Each function runs in this shell with nvm and the libraries it calls stubbed as shell
# functions, so a case decides what the stub answers and asserts what the function did with it. The order main calls
# them in is read as source in unit/toolchain.sh.
#
# Pure: the stubs stand in for every command a function would run against a toolchain, and the fixtures are a tree this
# file builds. Run without root.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UPDATER="${REPO_ROOT}/src/opt/ai-tools/bin/nvm-update.sh"

section "nvm-update: the prune keeps each version a launcher link names (unit)"

if [[ ! -d "${REPO_ROOT}/.git" || ! -r "${UPDATER}" ]]; then
    skip "the updater's functions" "not a checkout, so the updater cannot be read from the repository"
    finish; exit
fi
mktestdir

# The updater's emitters, recorded: a case reads what a function said and which of nvm's verbs it reached.
log()  { printf 'INFO : %s\n' "$*"; }
warn() { printf 'WARN : %s\n' "$*"; }

prune_body="$(extract_function "${UPDATER}" version_in_use; extract_function "${UPDATER}" prune_versions)"
if ! eval "${prune_body}" || ! declare -F prune_versions >/dev/null 2>&1 || ! declare -F version_in_use >/dev/null 2>&1
then
    fail "prune_versions or version_in_use is no longer a function this file can read out of ${UPDATER}"
    finish; exit
fi

# run_prune <case> <link-target|none>: a fixture toolchain holding v22.1.0 and v22.2.0, the alias on v22.2.0, and one
# stable launcher link naming <link-target> (a path under the fixture's versions directory is written as given), then
# prune_versions over it. Prints the function's output and one `left` line per version directory still there.
run_prune() {
    local case_dir="${TESTDIR}/$1" target="$2" ver
    mkdir -p "${case_dir}/home/.nvm/versions/node/v22.1.0/bin" "${case_dir}/home/.nvm/versions/node/v22.2.0/bin" \
        "${case_dir}/bin"
    [[ "${target}" == none ]] || ln -s "${target//@VERSIONS@/${case_dir}/home/.nvm/versions/node}" "${case_dir}/bin/acme"
    (
        HOME="${case_dir}/home"
        AI_TOOLS_NVM_UPDATE__BIN_DIR="${case_dir}/bin"
        nvm() {
            case "$1" in
                version)   printf 'v22.2.0\n' ;;
                alias)     printf 'default -> v22.2.0\n' ;;
                uninstall) printf 'nvm-uninstall %s\n' "$2"; rm -rf -- "${HOME}/.nvm/versions/node/$2" ;;
            esac
        }
        prune_versions default 2>&1
        for ver in "${HOME}/.nvm/versions/node"/v*/; do ver="${ver%/}"; printf 'left %s\n' "${ver##*/}"; done
    )
}

# The setup is proven before a verdict: the fixture's link names the version the case says.
out="$(run_prune setup @VERSIONS@/v22.1.0/bin/acme)"
link_target="$(readlink "${TESTDIR}/setup/bin/acme" 2>/dev/null || true)"
[[ "${link_target}" == "${TESTDIR}/setup/home/.nvm/versions/node/v22.1.0/bin/acme" ]] \
    && pass "setup: the fixture's stable link names v22.1.0 while the alias names v22.2.0" \
    || fail "setup: the fixture's link reads '${link_target}'"

# The state every way an agent is left on the old version reduces to: the alias moved, the link did not.
if grep -qx 'left v22.1.0' <<<"${out}" && ! grep -q 'nvm-uninstall' <<<"${out}"; then
    pass "a version a stable launcher link names is kept although no alias names it"
else
    fail "the prune removed the version a launcher link names: $(tr '\n' '|' <<<"${out}")"
fi

out="$(run_prune control @VERSIONS@/v22.2.0/bin/acme)"
if grep -qx 'nvm-uninstall v22.1.0' <<<"${out}" && ! grep -qx 'left v22.1.0' <<<"${out}" \
        && grep -qx 'left v22.2.0' <<<"${out}"; then
    pass "control: with the link repointed, the version no alias and no link names is removed"
else
    fail "control: the superseded version was not removed: $(tr '\n' '|' <<<"${out}")"
fi

out="$(run_prune outside /usr/bin/true)"
grep -qx 'nvm-uninstall v22.1.0' <<<"${out}" \
    && pass "a link outside the toolchain names no version and does not stop the prune" \
    || fail "a link outside the toolchain changed the prune: $(tr '\n' '|' <<<"${out}")"

# Each link the read cannot take keeps every version: the prune does not run on an input it could not read.
for unreadable in "relative=../home/.nvm/versions/node/v22.1.0/bin/acme" \
        "parent=@VERSIONS@/v22.2.0/../v22.1.0/bin/acme" "not-semver=@VERSIONS@/22.1/bin/acme" \
        "no-launcher=@VERSIONS@/v22.1.0"; do
    out="$(run_prune "${unreadable%%=*}" "${unreadable#*=}")"
    if grep -qx 'left v22.1.0' <<<"${out}" && ! grep -q 'nvm-uninstall' <<<"${out}" \
            && grep -q 'skipping the prune' <<<"${out}"; then
        pass "a link the read cannot take (${unreadable%%=*}) skips the prune and says so"
    else
        fail "a link the read cannot take (${unreadable%%=*}) did not skip the prune: $(tr '\n' '|' <<<"${out}")"
    fi
done

mkdir -p "${TESTDIR}/unlisted/home/.nvm/versions/node/v22.1.0" "${TESTDIR}/unlisted/home/.nvm/versions/node/v22.2.0" \
    "${TESTDIR}/unlisted/bin"
chmod 0000 "${TESTDIR}/unlisted/bin"
if [[ -r "${TESTDIR}/unlisted/bin" ]]; then
    skip "a launcher directory the prune cannot list" "this account reads a 0000 directory (root)"
else
    out="$(
        HOME="${TESTDIR}/unlisted/home"; AI_TOOLS_NVM_UPDATE__BIN_DIR="${TESTDIR}/unlisted/bin"
        nvm() { case "$1" in version) printf 'v22.2.0\n' ;; uninstall) printf 'nvm-uninstall %s\n' "$2" ;; esac; }
        prune_versions default 2>&1
    )"
    ! grep -q 'nvm-uninstall' <<<"${out}" && grep -q 'skipping the prune' <<<"${out}" \
        && pass "a launcher directory the prune cannot list skips the prune and says so" \
        || fail "an unlistable launcher directory did not skip the prune: $(tr '\n' '|' <<<"${out}")"
fi
chmod 0755 "${TESTDIR}/unlisted/bin"

# A listing that fails past the directory's permission bits -- an I/O error, an entry whose lstat fails -- is find's
# exit status, which a glob would read as a directory without links. The stub fails after the link it would have named.
mkdir -p "${TESTDIR}/list-fails/home/.nvm/versions/node/v22.1.0" "${TESTDIR}/list-fails/home/.nvm/versions/node/v22.2.0" \
    "${TESTDIR}/list-fails/bin"
ln -s "${TESTDIR}/list-fails/home/.nvm/versions/node/v22.1.0/bin/acme" "${TESTDIR}/list-fails/bin/acme"
out="$(
    HOME="${TESTDIR}/list-fails/home"; AI_TOOLS_NVM_UPDATE__BIN_DIR="${TESTDIR}/list-fails/bin"
    nvm() { case "$1" in version) printf 'v22.2.0\n' ;; uninstall) printf 'nvm-uninstall %s\n' "$2" ;; esac; }
    find() { return 1; }
    prune_versions default 2>&1
)"
! grep -q 'nvm-uninstall' <<<"${out}" && grep -q 'skipping the prune' <<<"${out}" \
    && pass "a launcher directory whose listing fails skips the prune and says so" \
    || fail "a failed listing of the launcher directory did not skip the prune: $(tr '\n' '|' <<<"${out}")"

section "nvm-update: an audit that does not verify ends the run before anything is activated (unit)"
# verify_toolchain_signatures, skip and die are the updater's own, read out of it; the verifier and the requirement
# reader are stubs a case sets, and the steps main runs after the audit are recorders. The program exits
# where the updater would, so a recorder it reaches is a step the run would have taken.
audit_body="$(for f in skip die verify_toolchain_signatures; do extract_function "${UPDATER}" "${f}"; done)"
if ! grep -q '^verify_toolchain_signatures() {' <<<"${audit_body}" || ! grep -q '^skip() {' <<<"${audit_body}"; then
    fail "verify_toolchain_signatures or skip is no longer a function this file can read out of ${UPDATER}"
    finish; exit
fi
# run_audit <stage> <verifier-status> <required: yes|no>: the audit, then the steps that follow it in main. Prints
# what the run said and reached, and `exit=<status> reason=<stamp reason>`.
run_audit() {
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    bash -c '
        set -euo pipefail
        EXIT_TRANSIENT=3; _run_skip_reason=""; verifier_status="$2"; required="$3"
        systemd-cat() { cat >/dev/null; }
        log()  { printf "INFO : %s\n" "$*"; }
        warn() { printf "WARN : %s\n" "$*"; }
        ai_tools_npm_verify__verify_signatures() { return "${verifier_status}"; }
        ai_tools_npm_verify__is_signature_required() { [[ "${required}" == yes ]]; }
        trap '"'"'printf "exit=%s reason=%s\n" "$?" "${_run_skip_reason}"'"'"' EXIT
        eval "$1"
        verify_toolchain_signatures "$4"
        for step in run_install_scripts relink_agent_launchers verify_agent_entrypoints repoint prune_versions; do
            printf "reached %s\n" "${step}"
        done
    ' _ "${audit_body}" "$2" "$3" "$1" 2>&1
}
# expect_audit <description> <stage> <status> <required> <exit> <reason|-> [<line pattern the run prints>]
expect_audit() {
    local desc="$1" out reached
    out="$(run_audit "$2" "$3" "$4")" || true
    reached="$(grep -c '^reached ' <<<"${out}" || true)"
    if [[ "$5" == 0 ]]; then
        if grep -qx "exit=0 reason=" <<<"${out}" && [[ "${reached}" -eq 5 ]]; then
            pass "${desc} -> the run continues"
        else
            fail "${desc}: the run did not continue: $(tr '\n' '|' <<<"${out}")"
        fi
        return 0
    fi
    if grep -qx "exit=$5 reason=${6/#-/}" <<<"${out}" && [[ "${reached}" -eq 0 ]] \
            && { [[ -z "${7:-}" ]] || grep -qE "$7" <<<"${out}"; }; then
        pass "${desc} -> exit $5${7:+ under ${7//[\^\$]/}}, no later step reached"
    else
        fail "${desc}: expected exit $5 reason '${6/#-/}'${7:+ and $7}, no later step: $(tr '\n' '|' <<<"${out}")"
    fi
}
for stage in in-use installed; do
    expect_audit "control: ${stage} audit verified" "${stage}" 0 yes 0 -
    expect_audit "control: ${stage} audit unable to verify, the registry declared unsigned" "${stage}" 2 no 0 -
    expect_audit "${stage} audit returning a status outside the contract" "${stage}" 127 no 1 - '^MSG-A5S8$'
done
for required in yes no; do
    expect_audit "in-use audit with an invalid signature (required=${required})" in-use 1 "${required}" 1 - '^MSG-V5U4$'
    expect_audit "installed audit with an invalid signature (required=${required})" installed 1 "${required}" 1 - \
        '^ERROR: npm signature verification FAILED'
done
expect_audit "in-use audit unable to verify" in-use 2 yes 3 npm-unverified '^MSG-H4R7$'
expect_audit "installed audit unable to verify" installed 2 yes 3 npm-unverified-installed '^MSG-M7K4$'

section "nvm-update: a verifier or resolver library that does not load is a fault before the first install (unit)"
# A copy of the updater whose library paths name the checkout's libraries, or a path that does not exist, with its
# identity library a stub that confirms the sandbox account and its stamp a fixture. Each control is the same copy
# with every library present, which the run passes to stop at the next refusal ahead of any install. The identity stub
# lets the copy run as root, so nothing it can reach is the host's: npm is a recorder that fails, defined in the fixture
# nvm.sh the copy sources, the cache remover does not load, and the launcher and pin directories are the testdir's.
CHECKOUT_LIB="${REPO_ROOT}/src/usr/local/lib/ai-tools"
printf 'ai_tools_sandbox_exec__is_sandbox_account() { return 0; }\n' > "${TESTDIR}/sandbox-exec-stub.lib.sh"
mkdir -p "${TESTDIR}/home-without-nvm" "${TESTDIR}/home-with-nvm/.nvm"
# The fixture nvm answers the current version and records every other verb, which is where an install would show; npm
# records each call and fails, so the verifier reads it as an npm that does not start.
printf '%s\n' 'nvm() { case "$1" in version) printf "v22.1.0\n" ;; *) printf "nvm-called %s\n" "$*" ;; esac; }' \
    'npm() { printf "npm-called %s\n" "$*"; return 1; }' > "${TESTDIR}/home-with-nvm/.nvm/nvm.sh"
mkdir -p "${TESTDIR}/launchers" "${TESTDIR}/pins"
systemd-cat() { cat >/dev/null; }
export -f systemd-cat
# run_updater_copy <case> <home> <missing: none|npm-verify|entrypoint-verify|providers>: run the copy; prints its
# output, `exit=<status>`, and the stamp's RESULT line.
run_updater_copy() {
    local copy="${TESTDIR}/$1-updater.sh" stamp="${TESTDIR}/$1.status" missing="${TESTDIR}/not-installed.lib.sh"
    sed -e "s|/usr/local/lib/ai-tools/sandbox-exec.lib.sh|${TESTDIR}/sandbox-exec-stub.lib.sh|" \
        -e "s|/usr/local/lib/ai-tools/cache-cleanup.lib.sh|${missing}|" \
        -e "s|/usr/local/lib/ai-tools/|${CHECKOUT_LIB}/|g" \
        -e "s|^readonly AI_TOOLS_NVM_UPDATE__BIN_DIR=.*|readonly AI_TOOLS_NVM_UPDATE__BIN_DIR=\"${TESTDIR}/launchers\"|" \
        -e "s|/var/opt/ai-tools/state/nvm-update.status|${stamp}|" "${UPDATER}" > "${copy}"
    case "$3" in
        npm-verify)        sed -i "s|${CHECKOUT_LIB}/npm-verify.lib.sh|${missing}|" "${copy}" ;;
        entrypoint-verify) sed -i "s|${CHECKOUT_LIB}/entrypoint-verify.lib.sh|${missing}|" "${copy}" ;;
        providers)         sed -i "s|${CHECKOUT_LIB}/providers.lib.sh|${missing}|" "${copy}" ;;
    esac
    : > "${stamp}"
    local status=0
    env -u INVOCATION_ID HOME="$2" AI_TOOLS_AGENTS_DIR="${TESTDIR}/agents.d" AI_TOOLS_ENTRYPOINT_PIN_DIR="${TESTDIR}/pins" \
        AI_TOOLS_OPERATOR_CONF="${TESTDIR}/operator.conf" bash "${copy}" v22.1.0 2>&1 || status=$?
    printf 'exit=%s\n' "${status}"
    grep '^RESULT=' "${stamp}" || printf 'RESULT=none\n'
}
# expect_load <description> <case> <home> <missing> <code|-> <the next refusal, which a failed load must not reach>
expect_load() {
    local out
    out="$(run_updater_copy "$2" "$3" "$4")"
    if [[ "$5" == - ]]; then
        if ! grep -q '^MSG-G4D8$\|^MSG-X4S2$' <<<"${out}" && grep -q "$6" <<<"${out}" \
                && ! grep -q '^nvm-called install\|^npm-called install\|^npm-called update' <<<"${out}"; then
            pass "$1 -> the run passes the load and stops at the next refusal, ahead of any install"
        else
            fail "$1: the run did not pass the load: $(tr '\n' '|' <<<"${out}")"
        fi
    elif grep -qx "$5" <<<"${out}" && grep -qx 'exit=1' <<<"${out}" && grep -qx 'RESULT=failed' <<<"${out}" \
            && ! grep -q "$6" <<<"${out}" && ! grep -q '^nvm-called\|^npm-called' <<<"${out}"; then
        pass "$1 -> exit 1 under $5, the stamp FAILED, no nvm verb reached"
    else
        fail "$1: expected exit 1 under $5 with a FAILED stamp ahead of '$6': $(tr '\n' '|' <<<"${out}")"
    fi
}
expect_load "control: every verifier library loads" control-verify "${TESTDIR}/home-without-nvm" none - \
    'nvm not found'
expect_load "npm-verify.lib.sh does not load" npm-verify "${TESTDIR}/home-without-nvm" npm-verify MSG-G4D8 \
    'nvm not found'
expect_load "entrypoint-verify.lib.sh does not load" entrypoint-verify \
    "${TESTDIR}/home-without-nvm" entrypoint-verify MSG-G4D8 'nvm not found'
# With the resolver loaded, the fixture's absent manifest directory is a configuration without an agent, so the run
# reaches the audit of the tree in use, which the checkout's verifier cannot make (its account name is not substituted).
expect_load "control: providers.lib.sh loads" control-providers "${TESTDIR}/home-with-nvm" none - '^MSG-H4R7$'
expect_load "providers.lib.sh does not load" providers "${TESTDIR}/home-with-nvm" providers MSG-X4S2 '^MSG-H4R7$'

section "nvm-update: the stamp reads a skip only where the run named its reason (unit)"
# A skipped stamp is what the status reports word as a run that correctly declined to act, so an exit 3 without a reason
# must not read as one.
stamp_body="$(extract_function "${UPDATER}" write_stamp)"
# stamp_after <exit-status> <reason>: write_stamp over a fixture stamp; prints the stamp's RESULT and REASON lines.
stamp_after() {
    : > "${TESTDIR}/write.status"
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    bash -c '
        NVM_UPDATE_STAMP="$2"; EXIT_TRANSIENT=3; _run_skip_reason="$4"; AI_TOOLS_NVM_UPDATE__BIN_DIR=/opt/ai-tools/bin
        warn() { printf "WARN : %s\n" "$*"; }
        eval "$1"; write_stamp "$3"
    ' _ "${stamp_body}" "${TESTDIR}/write.status" "$1" "$2" >/dev/null 2>&1
    grep -E '^(RESULT|REASON)=' "${TESTDIR}/write.status" | tr '\n' ' '
}
for row in "0||RESULT=ok " "3|offline|RESULT=skipped REASON=offline " \
        "3|npm-unverified-installed|RESULT=skipped REASON=npm-unverified-installed " "3||RESULT=failed " \
        "1||RESULT=failed "; do
    IFS='|' read -r status reason expected <<<"${row}"
    got="$(stamp_after "${status}" "${reason}")"
    [[ "${got}" == "${expected}" ]] \
        && pass "exit ${status}${reason:+ with reason ${reason}} stamps ${expected% }" \
        || fail "exit ${status}${reason:+ with reason ${reason}} stamped '${got}', expected '${expected}'"
done

finish
