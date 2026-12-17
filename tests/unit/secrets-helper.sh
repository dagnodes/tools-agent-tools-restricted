#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/secrets-helper.sh
# Hermetic unit tests for the deployed ai-tools-secrets helper, the root half of `atr projects secrets lock`
# and `unlock`. Run as root against a fixture project with a dummy registry and a fixture secret-patterns file.
# The areas: the checks every path passes before any path changes, each refusal leaving the tree byte for byte as it
# was; each row of the lock's table and of the unlock's; the questions, answered through a pseudo-terminal and refused
# without one; a path replaced between the list and the apply; and a refused secret-patterns file. The file is named
# so that no secret pattern matches it: a file the session writes under such a name is sealed by the handback.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-secrets"
readonly PERMISSIONS_LIB="/usr/local/lib/ai-tools/project-permissions.lib.sh"
section "ai-tools-secrets: lock and unlock named paths (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-secrets" "not installed at ${HELPER}"; finish; exit
fi
if ! command -v script >/dev/null 2>&1 || ! command -v setfacl >/dev/null 2>&1; then
    skip "ai-tools-secrets" "script(1) or setfacl is not installed"; finish; exit
fi
# shellcheck source=/dev/null
source "${PERMISSIONS_LIB}"

mktestdir
proj="${TESTDIR}/proj"
proj2="${TESTDIR}/proj2"
outside="${TESTDIR}/outside"
sandbox_uid="$(id -u "${SANDBOX_USER}")"
sandbox_gid="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)"

# build_tree: the fixture project, rebuilt whole before each section, every path the operator's unless it says
# otherwise.
build_tree() {
    rm -rf "${proj}" "${proj2}" "${outside}"
    mkdir -p "${proj}/keys" "${proj}/config" "${proj}/excluded" "${proj}/.git" "${proj}/opendir" "${proj2}" "${outside}"
    : > "${proj}/.env"; : > "${proj}/notes.txt"; : > "${proj}/sealed.txt"; : > "${proj}/config/dev.pem"
    : > "${proj}/excluded/file"; : > "${proj}/.git/config"; : > "${proj}/opendir/inner.txt"; : > "${proj}/hard"
    : > "${proj2}/file"; : > "${outside}/file"
    ln "${proj}/hard" "${proj}/hard2"
    ln -s notes.txt "${proj}/link"
    mkfifo "${proj}/fifo"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}" "${proj2}" "${outside}"
    chown -h "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/link"
    : > "${proj}/foreign.txt"                            # root's: a third party in the tree
    chmod 0755 "${TESTDIR}" "${proj}" "${proj2}" "${outside}" "${proj}/config" "${proj}/excluded" "${proj}/.git"
    chmod 0664 "${proj}/.env" "${proj}/notes.txt" "${proj}/excluded/file" "${proj}/.git/config" "${proj}/hard" \
        "${proj2}/file" "${outside}/file" "${proj}/foreign.txt"
    chmod 0600 "${proj}/config/dev.pem" "${proj}/opendir/inner.txt"
    chmod 0700 "${proj}/opendir"
    # The residue a path created in a claimed tree carries: the sandbox group, its ACL entry, setgid on a directory.
    chgrp "${SANDBOX_GROUP}" "${proj}/keys" "${proj}/sealed.txt"
    chmod 2775 "${proj}/keys"
    setfacl -m "g:${SANDBOX_GROUP}:rwX" -m "d:g:${SANDBOX_GROUP}:rwX" "${proj}/keys"
    setfacl -m "g:${SANDBOX_GROUP}:rw" "${proj}/sealed.txt"
    chmod 0600 "${proj}/sealed.txt"
}
# tree_state: every path's mode, owner, group and link count, and every ACL, as one text to compare.
tree_state() {
    find "${proj}" "${proj2}" "${outside}" -printf '%p %m %u:%g %n\n' | LC_ALL=C sort
    getfacl -R -p -s "${proj}" 2>/dev/null || true
}
# run_helper <outfile> <arg>... : the helper without a controlling terminal. Sets HELPER_RC.
run_helper() {
    local out="$1"; shift
    ( cd / && setsid -w "${HELPER}" "$@" ) < /dev/null > "${out}" 2>&1 && HELPER_RC=0 || HELPER_RC=$?
}
# run_helper_answering <answer> <outfile> <arg>... : the helper on a pseudo-terminal, which reads <answer> at its
# question. Sets HELPER_RC.
run_helper_answering() {
    local answer="$1" out="$2"; shift 2
    printf '%s\n' "${answer}" | ( cd / && script -qec "$(printf '%q ' "${HELPER}" "$@")" /dev/null ) > "${out}" 2>&1 \
        && HELPER_RC=0 || HELPER_RC=$?
}
# refused <label> <code> <status> <arg>... : the helper refuses with <code> at <status> and leaves the tree as it was.
refused() {
    local label="$1" code="$2" want="$3" before; shift 3
    before="$(tree_state)"
    run_helper "${TESTDIR}/refused.out" "$@"
    if (( HELPER_RC == want )) && [[ "$(tree_state)" == "${before}" ]]; then
        pass "${label}: refused at ${want}, the tree as it was"
    else
        fail "${label}: rc=${HELPER_RC} (want ${want}), tree changed: $([[ "$(tree_state)" == "${before}" ]] && echo no || echo yes): $(_san "$(head -c 400 "${TESTDIR}/refused.out")")"
    fi
    assert_msg "${code}" "$(cat "${TESTDIR}/refused.out")" "${label}"
}
# acl_of <path> : the path's ACL entries, one line, for a failure line and a match.
acl_of() { getfacl -c -p -- "$1" 2>/dev/null | tr '\n' ','; }
# grant_of <path> : the claim verifier's outcome for <path> (ai_tools_project_permissions__check_group).
grant_of() {
    local outcome="" detail=""
    mkdir -p "${TESTDIR}/verify"
    ai_tools_project_permissions__check_group "$1" "${TESTDIR}/verify" "${PROJECTS_UID}" "${sandbox_uid}" \
        "${sandbox_gid}" outcome detail
    printf '%s%s' "${outcome}" "${detail:+ (${detail})}"
}

mk_allowlist "@ ${proj}" "@ ${proj2}" "! ${proj}/excluded"
printf '.env\n*.pem\n!%s/config/dev.pem\n' "${proj}" > "${TESTDIR}/patterns"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns"

# ── The checks every path passes ─────────────────────────────────────────────
section "ai-tools-secrets: the checks before any path changes"
build_tree
run_helper "${TESTDIR}/usage.out" lock
if (( HELPER_RC == 2 )); then pass "a run naming no path is a usage refusal (exit 2)"; else fail "no path: rc=${HELPER_RC}"; fi
assert_msg MSG-G2G8 "$(cat "${TESTDIR}/usage.out")" "no path"
run_helper "${TESTDIR}/usage.out" unlock --yes "${proj}/sealed.txt"
if (( HELPER_RC == 2 )); then pass "unlock refuses --yes as a usage error"; else fail "unlock --yes: rc=${HELPER_RC}"; fi
assert_msg MSG-K4K4 "$(cat "${TESTDIR}/usage.out")" "unlock --yes"

refused "a relative path" MSG-A5A2 1 lock proj/notes.txt
refused "a path reached through a symbolic link" MSG-U6M5 1 lock "${proj}/link"
refused "a path outside every project" MSG-C5W9 1 lock "${outside}/file"
refused "a path a registry '!' line covers" MSG-C5W9 1 lock "${proj}/excluded/file"
refused "paths of two projects" MSG-X9J7 1 lock "${proj}/notes.txt" "${proj2}/file"
refused "the project's own directory" MSG-W3N4 1 lock "${proj}"
refused "a path inside .git" MSG-B5F4 1 unlock "${proj}/.git/config"
refused "a hardlinked file" MSG-N5A5 1 lock "${proj}/hard"
refused "a FIFO" MSG-C5D2 1 lock "${proj}/fifo"
refused "a third party's file" MSG-S3Y4 1 lock "${proj}/foreign.txt"
refused "a protected system directory" MSG-Q6H3 3 lock /etc
# A run whose second path is refused leaves its first path, which alone would lock without a question, as it was.
refused "a refused second path" MSG-A5A2 1 lock "${proj}/.env" proj/notes.txt
before="$(tree_state)"
( cd / && env -u SUDO_UID setsid -w "${HELPER}" lock "${proj}/.env" ) < /dev/null > "${TESTDIR}/nouid.out" 2>&1 \
    && HELPER_RC=0 || HELPER_RC=$?
if (( HELPER_RC == 1 )) && [[ "$(tree_state)" == "${before}" ]]; then
    pass "a run without the uid sudo sets is refused before any path changes"
else
    fail "no SUDO_UID: rc=${HELPER_RC}"
fi
assert_msg MSG-G2F6 "$(cat "${TESTDIR}/nouid.out")" "no SUDO_UID"

# A refused secret-patterns file refuses each direction before its first write.
printf '!%s/config\n' "${proj}" > "${TESTDIR}/patterns-refused"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-refused" refused "lock with a refused secret-patterns file" MSG-S5Z4 1 \
    lock "${proj}/.env"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-refused" refused "unlock with a refused secret-patterns file" MSG-S5Z4 1 \
    unlock "${proj}/sealed.txt"

# ── lock ─────────────────────────────────────────────────────────────────────
section "ai-tools-secrets: lock, each row of its table"
build_tree
refused "a path a '!' line covers" MSG-P4Y4 1 lock "${proj}/config/dev.pem"
if grep -qF "!${proj}/config/dev.pem" "${TESTDIR}/refused.out"; then
    pass "the '!' refusal names the line"
else
    fail "the '!' refusal does not name the line: $(_san "$(cat "${TESTDIR}/refused.out")")"
fi
run_helper "${TESTDIR}/lock.out" lock "${proj}/.env" "${proj}/sealed.txt"
if (( HELPER_RC == 0 )) \
        && [[ "$(stat -c '%a %U:%G' "${proj}/.env")" == "600 ${PROJECTS_USER}:${PROJECTS_GROUP}" ]] \
        && [[ "$(stat -c '%a %U:%G' "${proj}/sealed.txt")" == "600 ${PROJECTS_USER}:${PROJECTS_GROUP}" ]] \
        && [[ "$(acl_of "${proj}/sealed.txt")" != *"group:${SANDBOX_GROUP}:"* ]]; then
    pass "a secret-named file and an owner-only one lock without a question, 600, the residue stripped"
else
    fail "lock without a question: rc=${HELPER_RC}, .env $(stat -c '%a %U:%G' "${proj}/.env"), sealed.txt $(stat -c '%a %U:%G' "${proj}/sealed.txt") [$(acl_of "${proj}/sealed.txt")]: $(_san "$(cat "${TESTDIR}/lock.out")")"
fi
before="$(tree_state)"
run_helper "${TESTDIR}/lock.out" lock "${proj}/keys"
if (( HELPER_RC == 1 )) && [[ "$(tree_state)" == "${before}" ]]; then
    pass "a path no pattern names is refused without a terminal and without --yes, and the list is printed"
else
    fail "no terminal: rc=${HELPER_RC}: $(_san "$(cat "${TESTDIR}/lock.out")")"
fi
assert_msg MSG-S2E8 "$(cat "${TESTDIR}/lock.out")" "lock without a terminal"
grep -qF "${proj}/keys" "${TESTDIR}/lock.out" || fail "the refusal without a terminal did not print the list"
run_helper_answering n "${TESTDIR}/lock.out" lock "${proj}/keys" "${proj}/.env"
if (( HELPER_RC == 6 )) && [[ "$(tree_state)" == "${before}" ]]; then
    pass "a declined question exits 6 and changes no path, the ones it would lock without asking included"
else
    fail "declined: rc=${HELPER_RC}: $(_san "$(cat "${TESTDIR}/lock.out")")"
fi
run_helper "${TESTDIR}/lock.out" lock --yes "${proj}/keys"
if (( HELPER_RC == 0 )) \
        && [[ "$(stat -c '%a %U:%G' "${proj}/keys")" == "700 ${PROJECTS_USER}:${PROJECTS_GROUP}" ]] \
        && [[ "$(acl_of "${proj}/keys")" != *"${SANDBOX_GROUP}"* ]]; then
    pass "--yes answers the question: a directory locks 700, its setgid bit and sandbox entries gone"
else
    fail "--yes: rc=${HELPER_RC}, keys $(stat -c '%a %U:%G' "${proj}/keys") [$(acl_of "${proj}/keys")]: $(_san "$(cat "${TESTDIR}/lock.out")")"
fi
run_helper_answering y "${TESTDIR}/lock.out" lock "${proj}/notes.txt"
if (( HELPER_RC == 0 )) && [[ "$(stat -c '%a %U:%G' "${proj}/notes.txt")" == "600 ${PROJECTS_USER}:${PROJECTS_GROUP}" ]]; then
    pass "a yes at the question locks a path no pattern names"
else
    fail "answered yes: rc=${HELPER_RC}, notes.txt $(stat -c '%a %U:%G' "${proj}/notes.txt"): $(_san "$(cat "${TESTDIR}/lock.out")")"
fi

# ── unlock ───────────────────────────────────────────────────────────────────
section "ai-tools-secrets: unlock, each row of its table"
build_tree
before="$(tree_state)"
run_helper "${TESTDIR}/unlock.out" unlock "${proj}/notes.txt"
if (( HELPER_RC == 0 )) && [[ "$(tree_state)" == "${before}" ]] && grep -qF 'not locked' "${TESTDIR}/unlock.out"; then
    pass "a path that is not owner-only is reported as not locked and left as it is"
else
    fail "not locked: rc=${HELPER_RC}: $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi
chmod 0600 "${proj}/.env"
refused "an owner-only secret-named file no '!' line covers" MSG-R5B9 1 unlock "${proj}/.env"
if grep -qxF "    !${proj}/.env" "${TESTDIR}/refused.out"; then
    pass "the refusal prints the '!' line to add"
else
    fail "the '!' line to add is not printed: $(_san "$(cat "${TESTDIR}/refused.out")")"
fi
refused "a file inside an owner-only directory the run does not name" MSG-M9R2 1 unlock "${proj}/opendir/inner.txt"
grep -qF "${proj}/opendir" "${TESTDIR}/refused.out" || fail "the refusal does not name the owner-only directory"
before="$(tree_state)"
run_helper "${TESTDIR}/unlock.out" unlock "${proj}/config/dev.pem"
if (( HELPER_RC == 1 )) && [[ "$(tree_state)" == "${before}" ]] && grep -qF "${proj}/config/dev.pem" "${TESTDIR}/unlock.out"; then
    pass "unlock without a terminal prints the list and refuses, with no option to answer it"
else
    fail "unlock without a terminal: rc=${HELPER_RC}: $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi
assert_msg MSG-S2E8 "$(cat "${TESTDIR}/unlock.out")" "unlock without a terminal"
run_helper_answering n "${TESTDIR}/unlock.out" unlock "${proj}/config/dev.pem"
if (( HELPER_RC == 6 )) && [[ "$(tree_state)" == "${before}" ]]; then
    pass "a declined unlock exits 6 and changes no path"
else
    fail "declined unlock: rc=${HELPER_RC}: $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi
grep -qF "!${proj}/config/dev.pem" "${TESTDIR}/unlock.out" \
    && pass "the list names the '!' line that covers a secret-named path" \
    || fail "the list does not name the covering line: $(_san "$(cat "${TESTDIR}/unlock.out")")"
run_helper_answering y "${TESTDIR}/unlock.out" unlock "${proj}/config/dev.pem" "${proj}/opendir/inner.txt" "${proj}/opendir"
file_grant="$(grant_of "${proj}/config/dev.pem")"; inner_grant="$(grant_of "${proj}/opendir/inner.txt")"
dir_grant="$(grant_of "${proj}/opendir")"
if (( HELPER_RC == 0 )) && [[ "${file_grant}" == match && "${inner_grant}" == match && "${dir_grant}" == match ]] \
        && [[ "$(stat -c '%a' "${proj}/config/dev.pem")" == 660 && "$(stat -c '%a' "${proj}/opendir")" == 2770 ]]; then
    pass "a yes opens a covered file 660 and a directory 2770 with the file named beside it, each with the claim's grant"
else
    fail "unlock: rc=${HELPER_RC}, dev.pem ${file_grant} $(stat -c '%a' "${proj}/config/dev.pem"), inner.txt ${inner_grant}, opendir ${dir_grant} $(stat -c '%a' "${proj}/opendir"): $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi

# ── A path replaced between the list and the apply ───────────────────────────
# The question holds the run between the list and the apply. The file listed is renamed aside and another created at its
# name while the question waits; the apply must skip the new file, name it, and end non-zero.
section "ai-tools-secrets: a path replaced between the list and the apply"
build_tree
mkfifo "${TESTDIR}/answer"
# The status is read with `||`: the subshell inherits errexit, which would end it at the helper's non-zero exit
# before the status file is written.
( cd / && swap_status=0
  script -qec "$(printf '%q ' "${HELPER}" lock "${proj}/notes.txt")" /dev/null < "${TESTDIR}/answer" \
      > "${TESTDIR}/swap.out" 2>&1 || swap_status=$?
  printf '%s' "${swap_status}" > "${TESTDIR}/swap.rc" ) &
swap_job=$!
exec {answer_fd}> "${TESTDIR}/answer"
for _ in $(seq 100); do grep -q 'Lock the' "${TESTDIR}/swap.out" 2>/dev/null && break; sleep 0.2; done
if grep -q 'Lock the' "${TESTDIR}/swap.out" 2>/dev/null; then
    mv "${proj}/notes.txt" "${proj}/notes.moved"
    : > "${proj}/notes.txt"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/notes.txt"; chmod 0664 "${proj}/notes.txt"
    printf 'y\n' >&"${answer_fd}"
    exec {answer_fd}>&-
    wait "${swap_job}" || true
    swap_rc="$(cat "${TESTDIR}/swap.rc" 2>/dev/null || echo unread)"
    if [[ "${swap_rc}" == 1 ]] && [[ "$(perm "${proj}/notes.txt")" == 664 && "$(perm "${proj}/notes.moved")" == 664 ]] \
            && grep -qF "not changed: ${proj}/notes.txt" "${TESTDIR}/swap.out"; then
        pass "the replaced path is skipped, named, and the run exits 1 with both files as they were"
    else
        fail "replaced path: rc=${swap_rc}, notes.txt $(perm "${proj}/notes.txt"), notes.moved $(perm "${proj}/notes.moved"): $(_san "$(cat "${TESTDIR}/swap.out")")"
    fi
    assert_msg MSG-J3M3 "$(tr -d '\r' < "${TESTDIR}/swap.out")" "the replaced path"
else
    exec {answer_fd}>&-
    wait "${swap_job}" || true
    fail "the helper did not reach its question: $(_san "$(cat "${TESTDIR}/swap.out")")"
fi

finish
