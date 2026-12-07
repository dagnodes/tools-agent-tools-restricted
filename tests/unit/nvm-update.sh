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

finish
