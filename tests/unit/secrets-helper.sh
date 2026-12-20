#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/secrets-helper.sh
# Hermetic unit tests for the deployed ai-tools-secrets helper, the root half of `atr projects secrets lock`
# and `unlock`. Run as root against a fixture project with a dummy registry and a fixture secret-patterns file.
# The areas: the checks every path passes before any path changes, each refusal leaving the tree byte for byte as it
# was; each row of the lock's table and of the unlock's, the unlock's printed '!' line followed as its remedy states;
# the questions, answered through a pseudo-terminal and refused without one; an unlock whose change fails, driven
# through the helper's own functions; a path replaced between the list and the apply; and a refused secret-patterns
# file. The file is named so that no secret pattern matches it: a file the session writes under such a name is sealed
# by the handback.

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
    mkdir -p "${proj}/keys" "${proj}/config" "${proj}/excluded" "${proj}/.git/worktrees/test" "${proj}/opendir" \
        "${proj}/paused" "${proj2}" "${outside}"
    : > "${proj}/.env"; : > "${proj}/notes.txt"; : > "${proj}/sealed.txt"; : > "${proj}/config/dev.pem"
    : > "${proj}/excluded/file"; : > "${proj}/.git/config"; : > "${proj}/opendir/inner.txt"; : > "${proj}/hard"
    : > "${proj}/.git/worktrees/test/file"; : > "${proj}/paused/file"
    : > "${proj2}/file"; : > "${outside}/file"
    ln "${proj}/hard" "${proj}/hard2"
    ln -s notes.txt "${proj}/link"
    mkfifo "${proj}/fifo"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}" "${proj2}" "${outside}"
    chown -h "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/link"
    : > "${proj}/foreign.txt"                            # root's: a third party in the tree
    chmod 0755 "${TESTDIR}" "${proj}" "${proj2}" "${outside}" "${proj}/config" "${proj}/excluded" "${proj}/.git" \
        "${proj}/.git/worktrees" "${proj}/.git/worktrees/test" "${proj}/paused"
    chmod 0664 "${proj}/.env" "${proj}/notes.txt" "${proj}/excluded/file" "${proj}/.git/config" "${proj}/hard" \
        "${proj2}/file" "${outside}/file" "${proj}/foreign.txt" "${proj}/.git/worktrees/test/file" "${proj}/paused/file"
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
        "${sandbox_gid}" "" outcome detail
    printf '%s%s' "${outcome}" "${detail:+ (${detail})}"
}

# A disabled project nested in the first, and a project registered inside its .git, whose nearest entry is the one
# a path under it resolves to.
mk_allowlist "@ ${proj}" "@ ${proj2}" "! ${proj}/excluded" "% ${proj}/paused" "@ ${proj}/.git/worktrees/test"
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
# Each batch of this group names a path the run would change first, which the refusal of the second leaves as it was.
refused "a path under a registry '%' line, after a valid one" MSG-C5W9 1 lock "${proj}/.env" "${proj}/paused/file"
refused "a .git path a nested registry line names, after a valid one (lock)" MSG-B5F4 1 \
    lock "${proj}/.env" "${proj}/.git/worktrees/test/file"
refused "a .git path a nested registry line names, after a valid one (unlock)" MSG-B5F4 1 \
    unlock "${proj}/sealed.txt" "${proj}/.git/worktrees/test/file"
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
( cd / && SUDO_UID="${sandbox_uid}" setsid -w "${HELPER}" lock "${proj}/.env" ) < /dev/null > "${TESTDIR}/sbxuid.out" 2>&1 \
    && HELPER_RC=0 || HELPER_RC=$?
if (( HELPER_RC == 1 )) && [[ "$(tree_state)" == "${before}" ]]; then
    pass "a run whose sudo uid is the sandbox account's is refused before any path changes"
else
    fail "the sandbox account's uid: rc=${HELPER_RC}"
fi
assert_msg MSG-G2F6 "$(cat "${TESTDIR}/sbxuid.out")" "the sandbox account's uid"
# A sandbox account whose uid does not read: a copy of the installed helper asks for an account no host holds. The copy
# is read first for the one line it changes, so a run of the unchanged text is not taken for the refusal.
sed "s/id -u \"${SANDBOX_USER}\"/id -u \"ai-tools-test-absent-account\"/" "${HELPER}" > "${TESTDIR}/helper-absent"
if grep -qF 'id -u "ai-tools-test-absent-account"' "${TESTDIR}/helper-absent"; then
    ( cd / && SUDO_UID="${PROJECTS_UID}" setsid -w bash "${TESTDIR}/helper-absent" lock "${proj}/.env" ) < /dev/null \
        > "${TESTDIR}/absent.out" 2>&1 && HELPER_RC=0 || HELPER_RC=$?
    if (( HELPER_RC == 1 )) && [[ "$(tree_state)" == "${before}" ]]; then
        pass "a sandbox uid that does not read refuses the run before any path changes"
    else
        fail "an unread sandbox uid: rc=${HELPER_RC}: $(_san "$(head -c 400 "${TESTDIR}/absent.out")")"
    fi
    assert_msg MSG-X8R4 "$(cat "${TESTDIR}/absent.out")" "an unread sandbox uid"
else
    fail "the copy of the helper does not ask for the absent account -- the case is not evidence"
fi
# unlock refuses a path holding an operator's ai-tools configuration beside the backstop, at exit 3, after a valid path.
overlap_root="${PROJECTS_HOME}/.config"
if [[ -d "${overlap_root}/ai-tools" ]]; then
    overlap_before="$(stat -c '%U:%G %a' "${overlap_root}")|$(getfacl -p -c "${overlap_root}" 2>/dev/null)"
    refused "a path holding the operator's ai-tools configuration, after a valid one" MSG-U4F6 3 \
        unlock "${proj}/config/dev.pem" "${overlap_root}"
    if [[ "$(stat -c '%U:%G %a' "${overlap_root}")|$(getfacl -p -c "${overlap_root}" 2>/dev/null)" == "${overlap_before}" ]]; then
        pass "the configuration directory is left as it was"
    else
        fail "the configuration directory changed under a refused unlock"
    fi
else
    skip "the operator-configuration refusal" "${overlap_root}/ai-tools does not exist on this host"
fi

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
# The printed line is followed as the remedy states, over each state the operator's file can be in: a file holding
# patterns takes the line alone; a header alone takes the shipped set first, and the line alone there is the file
# the loader refuses. The unlock run again then lists the path (refusing only for want of a terminal). follow_remedy
# <label> <patterns-file> : run the unlock over <patterns-file>, add what the refusal prints as its remedy states,
# and run it again.
follow_remedy() {
    local label="$1" file="$2" line
    AI_TOOLS_SECRET_PATTERNS_FILE="${file}" run_helper "${TESTDIR}/remedy.out" unlock "${proj}/.env"
    line="$(sed -n 's/^    \(!.*\)$/\1/p' "${TESTDIR}/remedy.out")"
    if [[ -z "${line}" ]]; then
        fail "${label}: no '!' line printed: $(_san "$(cat "${TESTDIR}/remedy.out")")"; return
    fi
    # The appends unlock.md prints, each starting on a line of its own.
    if grep -qF 'append /usr/share/ai-tools/secret-patterns' "${TESTDIR}/remedy.out"; then
        { printf '\n'; cat /usr/share/ai-tools/secret-patterns; } >> "${file}"
    fi
    printf '\n%s\n' "${line}" >> "${file}"
    AI_TOOLS_SECRET_PATTERNS_FILE="${file}" run_helper "${TESTDIR}/remedy.out" unlock "${proj}/.env"
    if grep -qx MSG-S2E8 "${TESTDIR}/remedy.out" && grep -qF "${proj}/.env" "${TESTDIR}/remedy.out" \
            && ! grep -qx -e MSG-R5B9 -e MSG-S5Z4 "${TESTDIR}/remedy.out"; then
        pass "${label}: the remedy as printed lets the next run list the path"
    else
        fail "${label}: after the remedy: $(_san "$(cat "${TESTDIR}/remedy.out")")"
    fi
}
cp "${TESTDIR}/patterns" "${TESTDIR}/patterns-remedy"
follow_remedy "a file holding patterns" "${TESTDIR}/patterns-remedy"
printf '# the seeded header\n' > "${TESTDIR}/patterns-header"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-header" run_helper "${TESTDIR}/remedy.out" unlock "${proj}/.env"
cp "${TESTDIR}/patterns-header" "${TESTDIR}/patterns-line-alone"
sed -n 's/^    \(!.*\)$/\1/p' "${TESTDIR}/remedy.out" >> "${TESTDIR}/patterns-line-alone"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-line-alone" refused "control: the '!' line alone over a header" \
    MSG-S5Z4 1 unlock "${proj}/.env"
follow_remedy "a header alone" "${TESTDIR}/patterns-header"
# A last pattern without its line feed is a file the loader accepts; the append must not join the '!' line to it,
# which would leave a pattern that matches neither the path nor the names it matched before. A sibling the pattern names
# stays
# secret.
printf '.env\n*.pem\n*.sample' > "${TESTDIR}/patterns-unterminated"
follow_remedy "a last pattern without its line feed" "${TESTDIR}/patterns-unterminated"
if ( # shellcheck source=/dev/null
     source /usr/local/lib/ai-tools/conf.lib.sh && source /usr/local/lib/ai-tools/secret-patterns.lib.sh \
         && AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-unterminated" ai_tools_secret_patterns__load \
         && ai_tools_secret_patterns__is_secret_path "${proj}/other.sample" \
         && { exempt_status=0; ai_tools_secret_patterns__is_secret_path "${proj}/.env" || exempt_status=$?
              (( exempt_status == 1 )); } ) 2>/dev/null; then
    pass "a last pattern without its line feed: the pattern still names a sibling, and the line exempts the path"
else
    fail "a last pattern without its line feed: $(_san "$(cat "${TESTDIR}/patterns-unterminated")")"
fi
# A name the sanitizer would print with a `?`, a glob character in a '!' line: the refusal does not print a line,
# which would exempt every name it matches.
accented="${proj}/caf"$'\xc3\xa9'".pem"
: > "${accented}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${accented}"; chmod 0600 "${accented}"
refused "an owner-only secret-named file whose name prints with a replaced byte" MSG-R5B9 1 unlock "${accented}"
if ! grep -q '^    !' "${TESTDIR}/refused.out" && grep -qF 'rename it first' "${TESTDIR}/refused.out"; then
    pass "the refusal prints no '!' line for a name that does not print as written, and names the rename"
else
    fail "a replaced byte: $(_san "$(cat "${TESTDIR}/refused.out")")"
fi
rm -f "${accented}"
chmod 0000 "${proj}/notes.txt"
refused "an owner-only path whose owner does not hold a permission" MSG-B4E5 1 unlock "${proj}/notes.txt"
chmod 0664 "${proj}/notes.txt"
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
printf 'marker-dev-pem\n' > "${proj}/config/dev.pem"; printf 'marker-inner\n' > "${proj}/opendir/inner.txt"
run_helper_answering y "${TESTDIR}/unlock.out" unlock "${proj}/config/dev.pem" "${proj}/opendir/inner.txt" "${proj}/opendir"
file_grant="$(grant_of "${proj}/config/dev.pem")"; inner_grant="$(grant_of "${proj}/opendir/inner.txt")"
dir_grant="$(grant_of "${proj}/opendir")"
if (( HELPER_RC == 0 )) && [[ "${file_grant}" == match && "${inner_grant}" == match && "${dir_grant}" == match ]] \
        && [[ "$(stat -c '%a' "${proj}/config/dev.pem")" == 660 && "$(stat -c '%a' "${proj}/opendir")" == 2770 ]]; then
    pass "a yes opens a covered file 660 and a directory 2770 with the file named beside it, each with the claim's grant"
else
    fail "unlock: rc=${HELPER_RC}, dev.pem ${file_grant} $(stat -c '%a' "${proj}/config/dev.pem"), inner.txt ${inner_grant}, opendir ${dir_grant} $(stat -c '%a' "${proj}/opendir"): $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi
# The comparison is beside the access itself: the sandbox account reads each opened file and lists the directory.
if [[ "$(runuser -u "${SANDBOX_USER}" -- cat "${proj}/config/dev.pem" 2>/dev/null)" == marker-dev-pem \
        && "$(runuser -u "${SANDBOX_USER}" -- cat "${proj}/opendir/inner.txt" 2>/dev/null)" == marker-inner ]] \
        && runuser -u "${SANDBOX_USER}" -- ls "${proj}/opendir" >/dev/null 2>&1; then
    pass "the sandbox account reads each opened file and lists the opened directory"
else
    fail "the sandbox account does not reach what the unlock opened"
fi
# An ACL entry naming the sandbox account itself decides its access ahead of the group the unlock grants, so the unlock
# refuses the path and leaves the entry, which is the operator's restriction.
build_tree
setfacl -n -m "u:${SANDBOX_USER}:--x,m::---" "${proj}/opendir"
refused "an owner-only directory whose ACL names the sandbox account" MSG-E5N4 1 unlock "${proj}/opendir"
grep -qF "user:${sandbox_uid}:--x" "${TESTDIR}/refused.out" || fail "the refusal does not name the entry"
# Another account's entry the path's mode masks now would take effect under the unlock's mask, so the unlock refuses
# the path and leaves the entry; the same entry that does not grant a permission is the control, and the run reaches its
# list.
build_tree
setfacl -n -m "u:65533:rw-,m::---" "${proj}/config/dev.pem"
refused "an owner-only file carrying another account's masked entry" MSG-G5P7 1 unlock "${proj}/config/dev.pem"
grep -qF "the proposed access mask of rw- would give ACL entry user:65533:rw- additional permissions" "${TESTDIR}/refused.out" \
    && pass "the refusal names the access mask the unlock proposes and the entry" \
    || fail "the access entry's refusal: $(_san "$(cat "${TESTDIR}/refused.out")")"
setfacl -n -m "u:65533:---,m::---" "${proj}/config/dev.pem"
run_helper "${TESTDIR}/unlock.out" unlock "${proj}/config/dev.pem"
if grep -qx MSG-S2E8 "${TESTDIR}/unlock.out" && ! grep -qx MSG-G5P7 "${TESTDIR}/unlock.out"; then
    pass "control: another account's entry that does not grant a permission does not refuse the path"
else
    fail "control, an empty entry: $(_san "$(cat "${TESTDIR}/unlock.out")")"
fi
# A default entry: the unlock writes a default mask of rwx, so an entry already in effect under its default mask does
# not gain a bit and passes the check, while one the default mask holds back is refused naming the default mask.
# The first case is the assertion an earlier release held the other way, refusing every default entry that granted
# a bit.
setfacl -m "d:u:65533:r-x" "${proj}/opendir"
if command grep -qE '^default:mask::r-x' <<<"$(getfacl -p -n "${proj}/opendir" 2>/dev/null)"; then
    run_helper "${TESTDIR}/unlock.out" unlock "${proj}/opendir"
    if grep -qx MSG-S2E8 "${TESTDIR}/unlock.out" && ! grep -qx MSG-G5P7 "${TESTDIR}/unlock.out"; then
        pass "a default entry already in effect under its default mask passes the check and reaches the question"
    else
        fail "a default entry in effect: $(_san "$(cat "${TESTDIR}/unlock.out")")"
    fi
    # Accepted on a terminal, the unlock opens the directory, exits 0, and leaves the named entry as the operator set
    # it, still in effect under the default mask the unlock writes.
    run_helper_answering y "${TESTDIR}/unlock.out" unlock "${proj}/opendir"
    unlocked_acl="$(getfacl -p -n "${proj}/opendir" 2>/dev/null)"
    if (( HELPER_RC == 0 )) && command grep -qE '^default:user:65533:r-x([[:space:]]|$)' <<<"${unlocked_acl}" \
            && ! command grep -qE '^default:user:65533:r-x[[:space:]]+#effective:(-|r-)-' <<<"${unlocked_acl}" \
            && [[ "$(stat -c '%a' "${proj}/opendir")" == 2770 ]]; then
        pass "an accepted unlock exits 0, opens the directory to 2770, and the default entry stays in effect"
    else
        fail "the accepted unlock: rc=${HELPER_RC}, $(stat -c '%a' "${proj}/opendir"), $(tr '\n' ' ' <<<"${unlocked_acl}"): $(_san "$(cat "${TESTDIR}/unlock.out")")"
    fi
else
    fail "fixture: the default mask was not recalculated to r-x -- the case is not evidence"
fi
# The accepted unlock opened the directory, so the held-back case starts from a fresh, owner-only tree.
build_tree
setfacl -n -m "d:u::rwx,d:g::---,d:o::---,d:u:65533:rwx,d:m::r-x" "${proj}/opendir"
refused "an owner-only directory carrying another account's default entry the default mask holds back" MSG-G5P7 1 \
    unlock "${proj}/opendir"
grep -qF "the proposed default mask of rwx would give ACL entry default:user:65533:rwx additional permissions on newly created files or directories" \
    "${TESTDIR}/refused.out" \
    && pass "the refusal names the default mask the unlock proposes and what the entry reaches" \
    || fail "the default entry's refusal: $(_san "$(cat "${TESTDIR}/refused.out")")"
# Text that does not parse: the installed helper reads the ACL with the real getfacl, which writes the kernel's form,
# so the unlock's decision is read out of the helper as text and run with getfacl a function printing a line the claim's
# parser refuses. It records MSG-D2F6 and ends the run; the conflict function alone, over the real ACL of the same path,
# answers 1 as the control.
build_tree
unparsed_out="$( (
    # shellcheck source=/dev/null
    source /usr/local/lib/ai-tools/log.lib.sh
    # shellcheck source=/dev/null
    source /usr/local/lib/ai-tools/owner-only.lib.sh
    # shellcheck source=/dev/null
    source "${PERMISSIONS_LIB}"
    for function_name in _ai_tools_secrets__die _ai_tools_secrets__record_refusal _ai_tools_secrets__end_on_refusals \
            _ai_tools_secrets__format_path _ai_tools_secrets__find_unlock_conflict _ai_tools_secrets__decide_unlock; do
        eval "$(extract_function "${HELPER}" "${function_name}")"
        declare -F "${function_name}" >/dev/null || { echo "not extracted: ${function_name}"; exit 99; }
    done
    _AI_TOOLS_SECRETS__REFUSAL_COUNT=0 _AI_TOOLS_SECRETS__OPERATORS_GROUP_ID=""
    _AI_TOOLS_SECRETS__OPERATOR_UID="${PROJECTS_UID}" _AI_TOOLS_SECRETS__SANDBOX_UID="${sandbox_uid}"
    _AI_TOOLS_SECRETS__SANDBOX_GROUP_ID="${sandbox_gid}"
    control_status=0
    _ai_tools_secrets__find_unlock_conflict "${proj}/config/dev.pem" 600 "" || control_status=$?
    printf 'control=%s\n' "${control_status}"
    getfacl() { printf 'user::rw-\nuser:65533:rw\ngroup::---\nother::---\n'; }
    _AI_TOOLS_SECRETS__CHECK_PATHS=("${proj}/config/dev.pem") _AI_TOOLS_SECRETS__CHECK_MODES=(600)
    _AI_TOOLS_SECRETS__CHECK_TYPES=(file) _AI_TOOLS_SECRETS__APPLY_INDEXES=()
    _ai_tools_secrets__decide_unlock
    echo "reached the list"
) 2>&1 )" || true
if grep -qx 'control=1' <<<"${unparsed_out}" && grep -qx MSG-D2F6 <<<"${unparsed_out}" \
        && ! grep -qx 'reached the list' <<<"${unparsed_out}"; then
    pass "an ACL text the claim's parser refuses is refused under MSG-D2F6 before the list, beside a real ACL that reads"
else
    fail "an ACL text that does not parse: $(_san "${unparsed_out}")"
fi
# A directory enclosing the path that is not owner-only but names the sandbox account without search keeps the agent
# out.
build_tree
mkdir "${proj}/gated"; : > "${proj}/gated/file"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/gated"; chmod 0750 "${proj}/gated"; chmod 0600 "${proj}/gated/file"
setfacl -m "u:${SANDBOX_USER}:---" "${proj}/gated"
refused "a file under a directory whose ACL names the sandbox account without search" MSG-A2R7 1 \
    unlock "${proj}/gated/file"
# The same refusal where the directory's own bits keep the agent out: 0740 in the operator's group, which the sandbox
# account is not in, gives it neither the group's search nor the other bits'.
setfacl -b "${proj}/gated"; chmod 0740 "${proj}/gated"
refused "a file under a directory whose group and other bits do not let the agent search it" MSG-A2R7 1 \
    unlock "${proj}/gated/file"
# A directory whose owner does not search it would be opened without search for the agent too.
mkdir "${proj}/unsearched"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/unsearched"; chmod 0600 "${proj}/unsearched"
refused "an owner-only directory its owner does not search" MSG-N3R3 1 unlock "${proj}/unsearched"

# ── An unlock whose change fails ─────────────────────────────────────────────
# The installed helper finds setfacl on its fixed PATH, so a write that fails is driven through its own functions, read
# out of it as text and run in a subshell over this fixture with shell functions: `default-fail` fails the default
# write, which goes ahead of the access entries; `default-noop` returns 0 without writing it, which the read-back
# through the descriptor must catch; `readback-fail` lets every write land and fails the read-back; and `restore-fail`
# fails the read-back and every write the put-back makes. The selector's name is one no helper function declares a local
# of, since bash resolves a name to the nearest local in the call chain, and each firing is recorded, so a case
# whose fault did not fire fails. Each run names a path it does not depend on beside the failing one, so a failure must
# neither end the batch nor take another path's result.
section "ai-tools-secrets: an unlock whose change fails"
build_tree
chmod 0600 "${proj}/.env"
# drive_apply <fault> <patterns-file> <outfile> <path>... : the helper's order and apply over <path>..., named
# in that order, as unlock, with <fault> injected (`none` for no fault). Sets APPLY_RC and INJECTED_COUNT.
drive_apply() {
    local injected_acl_fault="$1" patterns_file="$2" out="$3"; shift 3
    : > "${TESTDIR}/injected"
    (
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/log.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/conf.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/secret-patterns.lib.sh
        for function_name in _ai_tools_secrets__log _ai_tools_secrets__warn _ai_tools_secrets__die \
                _ai_tools_secrets__format_path _ai_tools_secrets__find_unlock_conflict \
                _ai_tools_secrets__can_agent_search _ai_tools_secrets__find_blocking_ancestor \
                _ai_tools_secrets__order_paths_for_apply \
                _ai_tools_secrets__find_unopened_ancestor _ai_tools_secrets__unlock_fd \
                _ai_tools_secrets__restore_starting_state _ai_tools_secrets__describe_failure _ai_tools_secrets__apply; do
            eval "$(extract_function "${HELPER}" "${function_name}")"
            declare -F "${function_name}" >/dev/null || { echo "not extracted: ${function_name}"; exit 99; }
        done
        # record_fault: one line per firing of the selected fault.
        record_fault() { printf '%s\n' "${injected_acl_fault}" >> "${TESTDIR}/injected"; }
        setfacl() {
            case "${injected_acl_fault}:$1" in
                default-fail:-d) record_fault; return 1 ;;
                default-noop:-d) record_fault; return 0 ;;
                restore-fail:-b) record_fault; return 1 ;;
            esac
            command setfacl "$@"
        }
        case "${injected_acl_fault}" in
            readback-fail|restore-fail)
                # The read-back is the claim's comparison; failing it leaves every write in place. It fails
                # for the first path alone, so the path beside it is read back by the real comparison.
                eval "$(declare -f ai_tools_project_permissions__check_group_fd \
                    | sed '1s/^ai_tools_project_permissions__check_group_fd/real_check_group_fd/')"
                ai_tools_project_permissions__check_group_fd() {
                    if [[ -s "${TESTDIR}/injected" ]]; then real_check_group_fd "$@"; return; fi
                    local -n _stub_outcome="$7" _stub_detail="$8"
                    record_fault; _stub_outcome=unknown _stub_detail="injected"
                } ;;
        esac
        AI_TOOLS_SECRET_PATTERNS_FILE="${patterns_file}" ai_tools_secret_patterns__load || exit 98
        _AI_TOOLS_SECRETS__PATTERNS_FILE="${patterns_file}"
        _AI_TOOLS_SECRETS__DIRECTION=unlock _AI_TOOLS_SECRETS__PROJECT="${proj}"
        _AI_TOOLS_SECRETS__OPERATOR="${PROJECTS_USER}" _AI_TOOLS_SECRETS__OPERATOR_GROUP="${PROJECTS_GROUP}"
        _AI_TOOLS_SECRETS__OPERATOR_UID="${PROJECTS_UID}" _AI_TOOLS_SECRETS__SANDBOX_UID="${sandbox_uid}"
        _AI_TOOLS_SECRETS__SANDBOX_GROUP_ID="${sandbox_gid}" _AI_TOOLS_SECRETS__WORK_DIR="${TESTDIR}/verify"
        _AI_TOOLS_SECRETS__OPERATORS_GROUP_ID=""
        IFS=' ' read -r -a _AI_TOOLS_SECRETS__SANDBOX_GROUP_IDS <<< "$(id -G "${SANDBOX_USER}")"
        _AI_TOOLS_SECRETS__ACL_SPECIFICATION=""
        ai_tools_project_permissions__build_acl_specification _AI_TOOLS_SECRETS__ACL_SPECIFICATION \
            "${PROJECTS_USER}" "${SANDBOX_GROUP}"
        mkdir -p "${_AI_TOOLS_SECRETS__WORK_DIR}"
        _AI_TOOLS_SECRETS__CHECK_PATHS=() _AI_TOOLS_SECRETS__CHECK_IDENTITIES=() _AI_TOOLS_SECRETS__CHECK_TYPES=()
        _AI_TOOLS_SECRETS__CHECK_MODES=()
        for path in "$@"; do
            _AI_TOOLS_SECRETS__CHECK_PATHS+=("${path}")
            _AI_TOOLS_SECRETS__CHECK_IDENTITIES+=("$(stat -c '%d:%i' "${path}")")
            _AI_TOOLS_SECRETS__CHECK_TYPES+=("$(stat -c '%F' "${path}")")
            _AI_TOOLS_SECRETS__CHECK_MODES+=("$(stat -c '%a' "${path}")")
        done
        _AI_TOOLS_SECRETS__APPLY_INDEXES=("${!_AI_TOOLS_SECRETS__CHECK_PATHS[@]}")
        declare -A _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES=()
        _ai_tools_secrets__order_paths_for_apply
        _ai_tools_secrets__apply
    ) > "${out}" 2>&1 && APPLY_RC=0 || APPLY_RC=$?
    INJECTED_COUNT="$(grep -c '' "${TESTDIR}/injected" || true)"
}
# state_of <path> : the mode, owner, group and ACL of <path>, one line.
state_of() { printf '%s|%s' "$(stat -c '%a %U:%G' -- "$1")" "$(acl_of "$1")"; }
patterns="${TESTDIR}/patterns"
opendir_before="$(state_of "${proj}/opendir")"
drive_apply default-fail "${patterns}" "${TESTDIR}/apply.out" "${proj}/opendir" "${proj}/.env" "${proj}/config/dev.pem"
if (( APPLY_RC == 1 && INJECTED_COUNT == 1 )) && [[ "$(state_of "${proj}/opendir")" == "${opendir_before}" \
        && "$(grant_of "${proj}/.env")" == match && "$(grant_of "${proj}/config/dev.pem")" == match ]] \
        && grep -qF "failed: ${proj}/opendir -- it was put back as it was" "${TESTDIR}/apply.out" \
        && ! grep -qE "failed: ${proj}/(\.env|config)" "${TESTDIR}/apply.out"; then
    pass "a default write failing on the first path puts it back as it was, names it, and opens the paths after it"
else
    fail "default write fails first: rc=${APPLY_RC}, fired ${INJECTED_COUNT}, opendir $(state_of "${proj}/opendir") (was ${opendir_before}): $(_san "$(cat "${TESTDIR}/apply.out")")"
fi
assert_msg MSG-Y5C8 "$(cat "${TESTDIR}/apply.out")" "default write fails first"
assert_msg MSG-J3M3 "$(cat "${TESTDIR}/apply.out")" "default write fails first"
# A child named ahead of its directory is ordered after it, and is skipped while the directory stays sealed: the agent
# would not reach it, and opening the directory later would expose it with no decision on it. The sibling goes on.
build_tree
chmod 0600 "${proj}/.env"
inner_before="$(state_of "${proj}/opendir/inner.txt")"
drive_apply default-noop "${patterns}" "${TESTDIR}/apply.out" "${proj}/opendir/inner.txt" "${proj}/opendir" "${proj}/.env"
if (( APPLY_RC == 1 && INJECTED_COUNT == 1 )) && [[ "$(perm "${proj}/opendir")" == 700 \
        && "$(state_of "${proj}/opendir/inner.txt")" == "${inner_before}" && "$(grant_of "${proj}/.env")" == match ]] \
        && grep -qF "not changed: ${proj}/opendir/inner.txt -- the agent does not enter the directory ${proj}/opendir" \
            "${TESTDIR}/apply.out"; then
    pass "a writeless default write is caught and put back, and the path under that directory is skipped as it was"
else
    fail "child of a failed directory: rc=${APPLY_RC}, fired ${INJECTED_COUNT}, opendir $(perm "${proj}/opendir"), inner.txt $(state_of "${proj}/opendir/inner.txt"): $(_san "$(cat "${TESTDIR}/apply.out")")"
fi
# A read-back that fails after every write landed puts the path back at its own starting mode, so a retry opens it
# on those bits, read whole, the setgid bit included: a read-only file 0400 and a directory 0500 each end where a normal
# unlock would have put them, 0440 and 2550, and never with the owner's write. 0600 is the control.
for start_mode in 0400 0500 0600; do
    build_tree
    target="${proj}/.env"; want_mode="${start_mode#0}"
    if [[ "${start_mode}" == 0500 ]]; then target="${proj}/opendir"; fi
    chmod "${start_mode}" "${target}"
    target_before="$(state_of "${target}")"
    drive_apply readback-fail "${patterns}" "${TESTDIR}/apply.out" "${target}" "${proj}/config/dev.pem"
    put_back_rc="${APPLY_RC}" put_back_fired="${INJECTED_COUNT}" put_back_state="$(state_of "${target}")"
    drive_apply none "${patterns}" "${TESTDIR}/retry.out" "${target}"
    case "${start_mode}" in
        0400) want_mode=440 ;;
        0500) want_mode=2550 ;;
        0600) want_mode=660 ;;
    esac
    if (( put_back_rc == 1 && put_back_fired == 1 && APPLY_RC == 0 )) && [[ "${put_back_state}" == "${target_before}" \
            && "$(stat -c '%a' "${target}")" == "${want_mode}" && "$(grant_of "${target}")" == match \
            && "$(grant_of "${proj}/config/dev.pem")" == match ]]; then
        pass "a failed read-back puts a ${start_mode} path back as it was, and the retry opens it at ${want_mode}"
    else
        fail "read-back fails at ${start_mode}: put back rc=${put_back_rc} fired ${put_back_fired} state ${put_back_state} (was ${target_before}); retry rc=${APPLY_RC}, $(stat -c '%a' "${target}"), $(grant_of "${target}"): $(_san "$(cat "${TESTDIR}/apply.out" "${TESTDIR}/retry.out")")"
    fi
done
# Where the put-back fails too, the group and other bits come off and the owner's stay.
build_tree
chmod 0400 "${proj}/.env"
drive_apply restore-fail "${patterns}" "${TESTDIR}/apply.out" "${proj}/.env"
if (( APPLY_RC == 1 && INJECTED_COUNT == 2 )) && [[ "$(perm "${proj}/.env")" == 400 ]] \
        && grep -qF "it could not be put back as it was, at mode 400" "${TESTDIR}/apply.out" \
        && grep -qF "left owner-only at mode 400" "${TESTDIR}/apply.out"; then
    pass "a put-back that fails leaves the path owner-only at its owner's bits, and says so"
else
    fail "put-back fails: rc=${APPLY_RC}, fired ${INJECTED_COUNT}, .env $(perm "${proj}/.env"): $(_san "$(cat "${TESTDIR}/apply.out")")"
fi
assert_msg MSG-Y5C8 "$(cat "${TESTDIR}/apply.out")" "put-back fails"
# ── A path changed between the list and the apply ────────────────────────────
# The question holds the run between the list and the apply. Each case changes the tree while the question waits,
# in place where the case is about a property and not about the inode, and the apply must skip the path, name it,
# and end non-zero, with a path the change does not touch opened beside it where the case names one.
section "ai-tools-secrets: a path changed between the list and the apply"
# change_at_question <prompt> <change-function> <outfile> <arg>... : run the helper on a pseudo-terminal with <arg>...,
# run <change-function> once <prompt> is on screen, then answer yes. Sets CHANGE_RC, `unread` where the helper did not
# reach its question.
change_at_question() {
    local prompt="$1" change="$2" out="$3" job answer_fd; shift 3
    rm -f "${TESTDIR}/answer" "${TESTDIR}/change.rc"; mkfifo "${TESTDIR}/answer"
    # The status is read with `||`: the subshell inherits errexit, which would end it at the helper's non-zero exit
    # before the status file is written.
    ( cd / && change_status=0
      script -qec "$(printf '%q ' "${HELPER}" "$@")" /dev/null < "${TESTDIR}/answer" > "${out}" 2>&1 || change_status=$?
      printf '%s' "${change_status}" > "${TESTDIR}/change.rc" ) &
    job=$!
    exec {answer_fd}> "${TESTDIR}/answer"
    for _ in $(seq 100); do grep -q "${prompt}" "${out}" 2>/dev/null && break; sleep 0.2; done
    if grep -q "${prompt}" "${out}" 2>/dev/null; then
        "${change}"
        printf 'y\n' >&"${answer_fd}"
    fi
    exec {answer_fd}>&-
    wait "${job}" || true
    CHANGE_RC="$(cat "${TESTDIR}/change.rc" 2>/dev/null || echo unread)"
    grep -q "${prompt}" "${out}" 2>/dev/null || CHANGE_RC=unread
}
build_tree
replace_notes() {
    mv "${proj}/notes.txt" "${proj}/notes.moved"
    : > "${proj}/notes.txt"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/notes.txt"; chmod 0664 "${proj}/notes.txt"
}
change_at_question 'Lock the' replace_notes "${TESTDIR}/swap.out" lock "${proj}/notes.txt"
if [[ "${CHANGE_RC}" == 1 ]] && [[ "$(perm "${proj}/notes.txt")" == 664 && "$(perm "${proj}/notes.moved")" == 664 ]] \
        && grep -qF "not changed: ${proj}/notes.txt" "${TESTDIR}/swap.out"; then
    pass "the replaced path is skipped, named, and the run exits 1 with both files as they were"
else
    fail "replaced path: rc=${CHANGE_RC}, notes.txt $(perm "${proj}/notes.txt"), notes.moved $(perm "${proj}/notes.moved"): $(_san "$(cat "${TESTDIR}/swap.out")")"
fi
assert_msg MSG-J3M3 "$(tr -d '\r' < "${TESTDIR}/swap.out")" "the replaced path"
# The owner bits change in place, so the inode is the one listed and only its mode differs.
build_tree
chmod 0400 "${proj}/notes.txt"; chmod 0600 "${proj}/.env"
widen_owner_bits() { chmod 0600 "${proj}/notes.txt"; }
change_at_question 'Open the' widen_owner_bits "${TESTDIR}/mode.out" unlock "${proj}/notes.txt" "${proj}/config/dev.pem"
if [[ "${CHANGE_RC}" == 1 ]] && [[ "$(perm "${proj}/notes.txt")" == 600 && "$(acl_of "${proj}/notes.txt")" != *":${SANDBOX_GROUP}:"* \
        && "$(grant_of "${proj}/config/dev.pem")" == match ]] \
        && grep -qF "not changed: ${proj}/notes.txt -- its owner, links, mode or ACL changed since the list" "${TESTDIR}/mode.out"; then
    pass "owner bits changed in place while the question waits skip the path, and the other path opens"
else
    fail "owner bits changed: rc=${CHANGE_RC}, notes.txt $(perm "${proj}/notes.txt") [$(acl_of "${proj}/notes.txt")]: $(_san "$(cat "${TESTDIR}/mode.out")")"
fi
# An entry naming the sandbox account added while the question waits skips the path, with the entry left.
build_tree
add_sandbox_entry() { setfacl -n -m "u:${SANDBOX_USER}:--x,m::---" "${proj}/config/dev.pem"; }
change_at_question 'Open the' add_sandbox_entry "${TESTDIR}/entry.out" unlock "${proj}/config/dev.pem"
if [[ "${CHANGE_RC}" == 1 ]] && [[ "$(perm "${proj}/config/dev.pem")" == 600 \
        && "$(acl_of "${proj}/config/dev.pem")" == *"user:${SANDBOX_USER}:--x"* ]] \
        && grep -qF "not changed: ${proj}/config/dev.pem" "${TESTDIR}/entry.out"; then
    pass "an entry naming the sandbox account added while the question waits skips the path, the entry left"
else
    fail "entry added: rc=${CHANGE_RC}, dev.pem $(perm "${proj}/config/dev.pem") [$(acl_of "${proj}/config/dev.pem")]: $(_san "$(cat "${TESTDIR}/entry.out")")"
fi
# A directory enclosing the path sealed while the question waits: once unnamed, once named and left as it was, being
# shared at the list. The child is skipped, and a path beside the directory opens.
for parent_named in no yes; do
    build_tree
    # The directory is in the sandbox group, as a claimed one is, so the agent searches it until it is sealed.
    mkdir "${proj}/shared"; : > "${proj}/shared/inner"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/shared"; chgrp "${SANDBOX_GROUP}" "${proj}/shared"
    chmod 2750 "${proj}/shared"; chmod 0600 "${proj}/shared/inner"
    seal_shared() { chmod 0700 "${proj}/shared"; }
    parent_arguments=()
    [[ "${parent_named}" == no ]] || parent_arguments=("${proj}/shared")
    # The sibling is the covered config/dev.pem: a secret-named path no '!' line covers is refused before the question.
    change_at_question 'Open the' seal_shared "${TESTDIR}/parent.out" unlock "${parent_arguments[@]}" \
        "${proj}/shared/inner" "${proj}/config/dev.pem"
    if [[ "${CHANGE_RC}" == 1 ]] && [[ "$(perm "${proj}/shared/inner")" == 600 \
            && "$(acl_of "${proj}/shared/inner")" != *":${SANDBOX_GROUP}:"* \
            && "$(grant_of "${proj}/config/dev.pem")" == match ]] \
            && grep -qF "not changed: ${proj}/shared/inner -- the agent does not enter the directory ${proj}/shared" \
                "${TESTDIR}/parent.out"; then
        pass "a directory above the path sealed while the question waits skips the child (named: ${parent_named}), and the sibling opens"
    else
        fail "parent sealed (named: ${parent_named}): rc=${CHANGE_RC}, inner $(perm "${proj}/shared/inner") [$(acl_of "${proj}/shared/inner")]: $(_san "$(cat "${TESTDIR}/parent.out")")"
    fi
done

finish
