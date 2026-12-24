#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/safe-paths.sh
# Unit test for the protected-paths backstop (safe-paths.lib.sh), the shared list and guard the launch wrapper,
# the claim CLI, and every elevated helper source to refuse acting on a system directory even when the allowlist
# (mis)includes it. Pins the matching contract hermetically: it sources the deployed library and asserts
# the exact-or-ancestor rule -- a system directory (and "/") is protected, a user home root is protected exactly, while
# a real project nested under an operator home or the sandbox-clone area passes. Also checks the assert emits a refusal
# and returns non-zero on a protected target and is silent + zero on a safe one, and pins the second, narrower predicate
# beside it -- ai_tools_safe_paths__is_traverse_grant_allowed, which allows the acting operator's own home root
# for a traverse-only ACL and no other path. Run as root via sudo (the suite contract); the only case needing privilege
# (a foreign-owned fixture) skips without it, so the file also runs directly as an operator.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

readonly LIB="/usr/local/lib/ai-tools/safe-paths.lib.sh"
section "protected-paths backstop: shared list + guard (unit)"

mktestdir

# (0) The library loads the msg.lib.sh beside it, so a checkout's installer does not need an installed copy. It
#     runs ahead of the installed-library guard, which skips the file on a host without the base install. A copy
#     beside a stand-in msg.lib.sh loads the stand-in, and fails its load once the stand-in is removed, which
#     an installed msg.lib.sh would otherwise satisfy.
checkout_lib="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/src/usr/local/lib/ai-tools/safe-paths.lib.sh"
if [[ ! -r "${checkout_lib}" ]]; then
    skip "safe-paths.lib.sh loads msg.lib.sh from its own directory" "no checkout library at ${checkout_lib}"
else
    sibling_dir="${TESTDIR}/sibling-lib"; mkdir -p "${sibling_dir}"
    cp -- "${checkout_lib}" "${sibling_dir}/safe-paths.lib.sh"
    printf 'SIBLING_MSG_MARKER=loaded\n' > "${sibling_dir}/msg.lib.sh"
    # shellcheck disable=SC2016  # $1 is the inner shell's positional, passed after `_`
    sibling_probe='source "$1" || exit 1
printf "%s" "${SIBLING_MSG_MARKER:-absent}"
declare -F ai_tools_safe_paths__assert_safe_target >/dev/null && printf " guard"'
    sibling_load_output="$(env -i PATH=/usr/bin:/bin bash -c "${sibling_probe}" _ "${sibling_dir}/safe-paths.lib.sh" 2>&1)" \
        || true
    if [[ "${sibling_load_output}" == "loaded guard" ]]; then
        pass "safe-paths.lib.sh loads the msg.lib.sh beside it"
    else
        fail "safe-paths.lib.sh did not load the msg.lib.sh beside it (got: ${sibling_load_output})"
    fi
    rm -f -- "${sibling_dir}/msg.lib.sh"
    if ! env -i PATH=/usr/bin:/bin bash -c "${sibling_probe}" _ "${sibling_dir}/safe-paths.lib.sh" >/dev/null 2>&1; then
        pass "safe-paths.lib.sh fails its load with no msg.lib.sh beside it"
    else
        fail "safe-paths.lib.sh loaded with no msg.lib.sh beside it"
    fi
fi

if [[ ! -r "${LIB}" ]]; then
    skip "protected-paths backstop" "library not readable at ${LIB}"; finish; exit
fi
# shellcheck source=/dev/null
if ! source "${LIB}"; then
    skip "protected-paths backstop" "could not source ${LIB}"; finish; exit
fi

# (1) System directories -- and the filesystem root -- are protected (exact or ancestor).
#     A trailing slash and bare root normalise to the same verdict.
protected_ok=true
for p in / /etc /var /var/tmp /usr /usr/bin /usr/local /home /root /boot /opt /opt/ai-tools \
         /srv /dev /proc /sys /run /tmp /mnt /media /etc/ /usr/bin/; do
    if ! ai_tools_safe_paths__match_protected_path "${p}" >/dev/null; then
        fail "should be protected: ${p}"; protected_ok=false
    fi
done
${protected_ok} && pass "system directories and / are protected"

# (2) Real project trees nested under a protected parent are NOT protected -- descendants
#     pass, so operator homes and sandbox clones keep working.
safe_ok=true
for p in /home/alice/project /home/bob/code/app /var/opt/ai-tools/sandbox-projects/myrepo \
         /opt/myapp/work /usr/local/share-not-a-real-project/x /srv/www/site; do
    if ai_tools_safe_paths__match_protected_path "${p}" >/dev/null; then
        fail "descendant should be allowed: ${p}"; safe_ok=false
    fi
done
${safe_ok} && pass "project trees nested under a protected parent are allowed"

# (2b) A user home ROOT (direct child of /home) is protected exactly -- claiming a whole
#      home would hand the agent every dotfile and key in it -- while deeper paths pass
#      (asserted in case (2)). A trailing slash normalises to the same verdict.
home_ok=true
for p in /home/alice /home/bob /home/svc-ci/; do
    if ! ai_tools_safe_paths__match_protected_path "${p}" >/dev/null; then
        fail "user home root should be protected: ${p}"; home_ok=false
    fi
done
${home_ok} && pass "user home roots are protected"

# (3) An ancestor that CONTAINS a protected entry is itself protected (e.g. /opt contains
#     /opt/ai-tools). The match prints the offending entry.
if ai_tools_safe_paths__match_protected_path /opt >/dev/null; then
    pass "an ancestor containing a protected entry is protected"
else
    fail "/opt (ancestor of /opt/ai-tools) should be protected"
fi

# (4) ai_tools_safe_paths__assert_safe_target refuses a protected target: non-zero exit + a refusal
#     naming the path (rendered plain here since the captured fd is not a tty).
rc=0
err="$(ai_tools_safe_paths__assert_safe_target /etc "claim" 2>&1)" || rc=$?
if (( rc != 0 )) && [[ "${err}" == *"/etc"* ]]; then
    pass "assert refuses a protected target (non-zero exit, refusal emitted)"
else
    fail "assert should refuse /etc (rc=${rc}, msg='${err}')"
fi

# (5) ai_tools_safe_paths__assert_safe_target passes a safe target silently with a zero exit.
rc=0
err="$(ai_tools_safe_paths__assert_safe_target /home/tester/myproject "claim" 2>&1)" || rc=$?
if (( rc == 0 )) && [[ -z "${err}" ]]; then
    pass "assert passes a safe target silently (zero exit, no output)"
else
    fail "assert should pass /home/tester/myproject silently (rc=${rc}, msg='${err}')"
fi

# ── The traverse-grant predicate ─────────────────────────────────────────────
# ai_tools_safe_paths__is_traverse_grant_allowed vets a strictly weaker operation than the target backstop backstop: one
# `u:ai-tools:--x` entry on ONE directory, which grants search permission and not read. It therefore allows the acting
# operator's OWN home root, which the backstop refuses as a target -- so these assertions are about the difference
# between the two, and case (2b) still stands unchanged. What keeps the carve-out from becoming a hole is the owner
# argument: it is checked before the home-root exemption, so the exemption reaches exactly one account's home.
section "traverse-grant predicate (unit)"

# This file stays runnable unprivileged (it drives a pure library), so the fixture ownership is only asserted where it
# can be arranged: run as root the testdir is root-owned and has to be handed over, run as the operator it is already
# theirs.
owned="${TESTDIR}/owned"; mkdir -p "${owned}"
if [[ "$(id -u)" -eq 0 ]]; then chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${owned}"; fi

# (6) An ordinary directory the owner holds is grantable -- the case that has always worked.
if ai_tools_safe_paths__is_traverse_grant_allowed "${owned}" "${PROJECTS_USER}"; then
    pass "an ordinary directory the operator owns is grantable"
else
    fail "an operator-owned directory was refused: ${owned}"
fi

# (7) The owner guard: a directory the operator does not hold is refused.
if [[ "$(id -u)" -eq 0 ]]; then
    foreignowned="${TESTDIR}/root-owned"; mkdir -p "${foreignowned}"   # stays root-owned
    if ai_tools_safe_paths__is_traverse_grant_allowed "${foreignowned}" "${PROJECTS_USER}"; then
        fail "a directory owned by root was reported grantable: ${foreignowned}"
    else
        pass "a directory the operator does not own is refused"
    fi
else
    skip "owner guard" "cannot create a foreign-owned fixture unprivileged"
fi

# (8) Every system directory stays refused, home roots included -- /home itself is a protected
#     entry and is nobody's home, so no exemption can reach it.
sys_ok=true
for p in / /etc /home /usr /var /opt /opt/ai-tools; do
    if ai_tools_safe_paths__is_traverse_grant_allowed "${p}" root; then
        fail "system directory reported grantable: ${p}"; sys_ok=false
    fi
done
${sys_ok} && pass "system directories (and /home) are never grantable"

# (9) The carve-out, in both directions: the operator's OWN home root is grantable, and the same
#     path asked for a different account is not. The second is the "any other user's home root"
#     case -- a home root is grantable only to the account whose home it is.
if [[ "${PROJECTS_HOME}" =~ ^/home/[^/]+$ && -d "${PROJECTS_HOME}" ]]; then
    if ai_tools_safe_paths__is_traverse_grant_allowed "${PROJECTS_HOME}" "${PROJECTS_USER}"; then
        pass "the operator's own home root is grantable (traverse only)"
    else
        fail "the operator's own home root was refused: ${PROJECTS_HOME}"
    fi
    if id nobody >/dev/null 2>&1; then
        if ai_tools_safe_paths__is_traverse_grant_allowed "${PROJECTS_HOME}" nobody; then
            fail "another account's home root was reported grantable: ${PROJECTS_HOME}"
        else
            pass "a home root is not grantable to an account whose home it is not"
        fi
    else
        skip "foreign home root" "user 'nobody' not present"
    fi
else
    skip "own home root" "${PROJECTS_HOME} is not a /home/<user> home root"
fi

# (10) Fail closed on inputs that name no directory: a missing path, a file rather than a directory,
#      and an empty owner all refuse rather than default to granting.
closed_ok=true
: > "${TESTDIR}/afile"
for args in "${TESTDIR}/does-not-exist ${PROJECTS_USER}" "${TESTDIR}/afile ${PROJECTS_USER}"; do
    # shellcheck disable=SC2086  # deliberate word-splitting of the two-argument case
    if ai_tools_safe_paths__is_traverse_grant_allowed ${args}; then
        fail "grantable for '${args}'"; closed_ok=false
    fi
done
if ai_tools_safe_paths__is_traverse_grant_allowed "${owned}" ""; then
    fail "grantable with no owner named"; closed_ok=false
fi
${closed_ok} && pass "a missing path, a non-directory, and an unnamed owner all refuse"

# ── ai_tools_safe_paths__is_pinned_fd_at_path: the pinned inode is the one at the authorized path ─────────────────────
# The control case shows the helpers' identity reads agreeing on a directory OUTSIDE the tree once an ancestor is
# a symlink; without it a refusal here would not be evidence that the predicate is what refuses.
section "protected-paths backstop: a pinned descriptor is held to its authorized path"
pin_tree="${TESTDIR}/pin-tree"; pin_outside="${TESTDIR}/pin-outside"
mkdir -p "${pin_tree}/real" "${pin_outside}/inside"
ln -s "${pin_outside}" "${pin_tree}/link"
exec {pin_fd}< "${pin_tree}/real"
if ai_tools_safe_paths__is_pinned_fd_at_path "${pin_fd}" "${pin_tree}/real"; then
    pass "a descriptor opened at a real path is at that path"
else
    fail "a real path read back as '$(readlink "/proc/self/fd/${pin_fd}")'"
fi
exec {pin_fd}<&-

pin_before="$(stat -c '%d:%i' "${pin_tree}/link/inside")"
exec {pin_fd}< "${pin_tree}/link/inside"
pin_after="$(stat -L -c '%d:%i' "/proc/self/fd/${pin_fd}")"
if [[ "${pin_before}" == "${pin_after}" ]]; then
    pass "control: the identity read through a symlinked ancestor agrees with the pinned inode's"
else
    fail "control: the identities differ (${pin_before} vs ${pin_after}), so the inode check is what refuses below"
fi
if ! ai_tools_safe_paths__is_pinned_fd_at_path "${pin_fd}" "${pin_tree}/link/inside"; then
    pass "a path reached through a symlinked ancestor is refused"
else
    fail "a path reached through a symlinked ancestor passed"
fi
exec {pin_fd}<&-

exec {pin_fd}< "${pin_tree}/real"
mv "${pin_tree}/real" "${pin_tree}/moved"
if ! ai_tools_safe_paths__is_pinned_fd_at_path "${pin_fd}" "${pin_tree}/real"; then
    pass "a directory renamed after the open is refused"
else
    fail "a directory renamed after the open passed"
fi
rmdir "${pin_tree}/moved"
if ! ai_tools_safe_paths__is_pinned_fd_at_path "${pin_fd}" "${pin_tree}/real"; then
    pass "a directory unlinked after the open is refused"
else
    fail "a directory unlinked after the open passed"
fi
exec {pin_fd}<&-
if ! ai_tools_safe_paths__is_pinned_fd_at_path "${pin_fd}" "${pin_tree}/real" \
        && ! ai_tools_safe_paths__is_pinned_fd_at_path "" "${pin_tree}" \
        && ! ai_tools_safe_paths__is_pinned_fd_at_path 0 ""; then
    pass "a closed descriptor and an empty argument each refuse"
else
    fail "a closed descriptor or an empty argument passed"
fi

# ── ai_tools_safe_paths__open_pinned_path: the shared pin ─────────────────────────────────────────────────────────────
# The pin ai-tools-lockdown and ai-tools-secrets apply through. A real file and a real directory are the controls
# that it pins; each refusal must also leave no descriptor open, read as the count of this shell's descriptors.
section "protected-paths backstop: the shared pin of a path"
if ! declare -F ai_tools_safe_paths__open_pinned_path >/dev/null 2>&1; then
    skip "the shared pin" "the installed library does not define ai_tools_safe_paths__open_pinned_path"
else
    open_tree="${TESTDIR}/open-tree"; open_outside="${TESTDIR}/open-outside"
    mkdir -p "${open_tree}/dir" "${open_outside}/inside"
    printf 'x\n' > "${open_tree}/file"
    ln -s "${open_outside}" "${open_tree}/link"
    ln -s "${open_tree}/file" "${open_tree}/file-link"
    mkfifo "${open_tree}/fifo"
    # descriptor_count -- the number of descriptors this shell holds open.
    descriptor_count() { local -a held=(/proc/$$/fd/*); printf '%s' "${#held[@]}"; }
    # pin <path> [<identity>] -- run the pin in this shell, close what it opened, and set PIN_RC and PIN_HELD.
    pin() {
        PIN_RC=0
        ai_tools_safe_paths__open_pinned_path "$@" || PIN_RC=$?
        PIN_HELD="${AI_TOOLS_SAFE_PATHS__PINNED_FD}"
        if [[ -n "${PIN_HELD}" ]]; then exec {PIN_HELD}<&-; fi
    }
    held_before="$(descriptor_count)"
    file_identity="$(stat -c '%d:%i' "${open_tree}/file")"
    pin "${open_tree}/file"
    if (( PIN_RC == 0 )) && [[ -n "${PIN_HELD}" && "${AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY}" == "${file_identity}" \
            && "${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}" == "regular file" && "${AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT}" == 1 \
            && "${AI_TOOLS_SAFE_PATHS__PINNED_UID}" == "$(stat -c '%u' "${open_tree}/file")" \
            && "${AI_TOOLS_SAFE_PATHS__PINNED_MODE}" == "$(stat -c '%a' "${open_tree}/file")" ]]; then
        pass "control: a regular file at its real path is pinned, with its identity, type, links, owner and mode"
    else
        fail "control: rc=${PIN_RC}, fd '${PIN_HELD}', identity ${AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY} (want ${file_identity}), type '${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}', links '${AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT}' -- the refusals below are not evidence"
    fi
    pin "${open_tree}/file" "${file_identity}"
    if (( PIN_RC == 0 )); then
        pass "control: the identity recorded at the list pins the same file"
    else
        fail "control: the recorded identity refused the same file (rc=${PIN_RC})"
    fi
    pin "${open_tree}/dir"
    if (( PIN_RC == 0 )) && [[ "${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}" == directory ]]; then
        pass "a directory at its real path is pinned as a directory"
    else
        fail "directory: rc=${PIN_RC}, type '${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}'"
    fi
    pin "${open_tree}/file" "${file_identity%%:*}:1"
    if (( PIN_RC == 1 )) && [[ -z "${PIN_HELD}${AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY}" ]]; then
        pass "a path whose identity differs from the one recorded at the list is refused"
    else
        fail "a differing recorded identity: rc=${PIN_RC}, fd '${PIN_HELD}' (want 1, none)"
    fi
    mv "${open_tree}/file" "${open_tree}/file-was"
    printf 'y\n' > "${open_tree}/file"
    pin "${open_tree}/file" "${file_identity}"
    if (( PIN_RC == 1 )); then
        pass "another file put at the listed name is refused under the identity recorded at the list"
    else
        fail "a replaced file passed under the recorded identity (rc=${PIN_RC})"
    fi
    pin "${open_tree}/link/inside"
    if (( PIN_RC == 1 )) && [[ -z "${PIN_HELD}" ]]; then
        pass "a directory reached through a symlinked ancestor is refused"
    else
        fail "a symlinked ancestor: rc=${PIN_RC}, fd '${PIN_HELD}' (want 1, none)"
    fi
    pin "${open_tree}/file-link"
    pin_link_rc="${PIN_RC}"
    pin "${open_tree}/fifo"
    if (( pin_link_rc == 2 && PIN_RC == 2 )); then
        pass "a symbolic link and a FIFO are each refused as another type, before the open"
    else
        fail "another type: symlink rc=${pin_link_rc}, FIFO rc=${PIN_RC} (want 2 each)"
    fi
    pin "${open_tree}/absent"
    if (( PIN_RC == 1 )); then
        pass "a path that does not exist is refused"
    else
        fail "an absent path: rc=${PIN_RC} (want 1)"
    fi
    # A directory service can name a group with a space, and the link count can change between the two reads; stat is
    # a shell function here that rewrites the real reading, so neither needs host state. The control is the real
    # reading.
    printf 'x\n' > "${open_tree}/spaced"
    stat() {
        local record
        record="$(command stat "$@")" || return
        case "${STAT_REWRITE:-}" in
            group) [[ "$*" == *'%G'* ]] && record="${record%$'\n'*}"$'\n''domain users' ;;
            links) [[ " $* " != *' -L '* ]] && record="${record/ 1 / 2 }" ;;
        esac
        printf '%s\n' "${record}"
    }
    STAT_REWRITE=group pin "${open_tree}/spaced"
    if (( PIN_RC == 0 )) && [[ "${AI_TOOLS_SAFE_PATHS__PINNED_GROUP}" == "domain users" \
            && "${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}" == "regular file" && "${AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT}" == 1 ]]; then
        pass "a group name carrying a space is read whole, and the type and link count beside it stay apart"
    else
        fail "a spaced group: rc=${PIN_RC}, group '${AI_TOOLS_SAFE_PATHS__PINNED_GROUP}', type '${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}', links '${AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT}'"
    fi
    STAT_REWRITE=links pin "${open_tree}/spaced"
    if (( PIN_RC == 1 )) && [[ -z "${PIN_HELD}" ]]; then
        pass "a regular file whose link count differs between the path and the descriptor is refused"
    else
        fail "a link count that changed between the reads: rc=${PIN_RC}, fd '${PIN_HELD}' (want 1, none)"
    fi
    unset -f stat
    held_after="$(descriptor_count)"
    if [[ "${held_after}" == "${held_before}" ]]; then
        pass "no refusal leaves a descriptor open"
    else
        fail "this shell held ${held_before} descriptors before the pins and ${held_after} after"
    fi
fi

section "operator-configuration overlap: ai_tools_safe_paths__find_operator_config_overlap (unit)"
# The checkout's library, in a fresh shell per case, with getent answering from a table of homes in the testdir
# (`absent` exit 2, `broken` exit 1, `relative` a home that is not absolute) and ai_tools_conf__read_list
# from the case's list, exit status and invalid mark. Prints the record and `rc=<status>`.
reader_home="${TESTDIR}/reader-home"; reader_target="${TESTDIR}/reader-target"
mkdir -p "${reader_home}/.config/ai-tools/inner" "${reader_home}/.config/ai-tools-sibling" "${reader_target}"
linked_home="${TESTDIR}/linked-home"; mkdir -p "${linked_home}" "${TESTDIR}/linked-config/ai-tools"
ln -s "${TESTDIR}/linked-config" "${linked_home}/.config"
# A ~/.config/ai-tools that is a link to a directory whose own name ends in a line feed, so the resolved configuration
# directory ends in one: a bare capture strips it and reads the sibling without one.
newline_home="${TESTDIR}/newline-home"; newline_config="${TESTDIR}/real-config"$'\n'
mkdir -p "${newline_home}/.config" "${newline_config}/inner" "${TESTDIR}/real-config/inner"
ln -s "${newline_config}" "${newline_home}/.config/ai-tools"
# Links on the written path whose destinations sit elsewhere: an ai-tools link out of a real .config (stow's layout),
# and a .config link out of the home. A project holding the link holds the entry root reads the registry through.
stow_home="${TESTDIR}/stow-home"; mkdir -p "${stow_home}/.config/other" "${TESTDIR}/stow-target" "${stow_home}/projects"
ln -s "${TESTDIR}/stow-target" "${stow_home}/.config/ai-tools"
inter_home="${TESTDIR}/inter-home"; mkdir -p "${inter_home}/projects" "${TESTDIR}/inter-config/ai-tools"
ln -s "${TESTDIR}/inter-config" "${inter_home}/.config"
# A link among the home's own ancestors, and one met inside another link's target: bridge points out of shared, and its
# target is reached through a second link, relay, in mid.
mkdir -p "${TESTDIR}/shared/other" "${TESTDIR}/mid" "${TESTDIR}/far/bob/.config/ai-tools"
ln -s "${TESTDIR}/far" "${TESTDIR}/mid/relay"
ln -s "${TESTDIR}/mid/relay" "${TESTDIR}/shared/bridge"
# reader_run <path> [<operator>...] : the reader over <path>; READ_STATUS, LIST_INVALID and NO_CONF shape the list read,
# and READER_HOME moves alpha's home.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
reader_run() {
    env READ_STATUS="${READ_STATUS:-0}" LIST_INVALID="${LIST_INVALID:-0}" NO_CONF="${NO_CONF:-0}" \
        LIST="${LIST:-alpha}" READER_HOME="${READER_HOME:-${reader_home}}" LINKED_HOME="${linked_home}" \
        NEWLINE_HOME="${newline_home}" STOW_HOME="${stow_home}" INTER_HOME="${inter_home}" \
        BRIDGED_HOME="${TESTDIR}/shared/bridge/bob" READLINK_STUB="${READLINK_STUB:-}" \
        TESTDIR_BIN="${TESTDIR_BIN:-}" "${BASH}" -c '
        set -euo pipefail
        source "$1"
        case "${READLINK_STUB}" in
            absent)  PATH="${TESTDIR_BIN}" ;;
            blocked) readlink() { printf "bash: line 1: /usr/bin/readlink: Permission denied\n" >&2; return 126; } ;;
        esac
        (( NO_CONF )) || ai_tools_conf__read_list() {
            (( READ_STATUS == 0 )) || return "${READ_STATUS}"
            local -n _reader_list="$1"; IFS=" " read -r -a _reader_list <<<"${LIST}"
            ai_tools_conf__list_invalid="${LIST_INVALID}"
            (( ! ai_tools_conf__list_invalid )) || _reader_list=(); }
        getent() { case "$2" in
                       alpha)    printf "alpha:x:1:1::%s:/bin/bash\n" "${READER_HOME}" ;;
                       linked)   printf "linked:x:2:2::%s:/bin/bash\n" "${LINKED_HOME}" ;;
                       newline)  printf "newline:x:4:4::%s:/bin/bash\n" "${NEWLINE_HOME}" ;;
                       stow)     printf "stow:x:5:5::%s:/bin/bash\n" "${STOW_HOME}" ;;
                       inter)    printf "inter:x:6:6::%s:/bin/bash\n" "${INTER_HOME}" ;;
                       bridged)  printf "bridged:x:7:7::%s:/bin/bash\n" "${BRIDGED_HOME}" ;;
                       relative) printf "relative:x:3:3::relative-home:/bin/bash\n" ;;
                       broken)   return 1 ;;
                       *)        return 2 ;; esac; }
        rc=0; record="$(ai_tools_safe_paths__find_operator_config_overlap "${@:2}")" || rc=$?
        printf "%s|rc=%s\n" "${record//$'"'"'\t'"'"'/ }" "${rc}"
    ' _ "${checkout_lib}" "$@" 2>&1
}
if [[ ! -r "${checkout_lib}" ]]; then
    skip "operator-configuration overlap" "no checkout library at ${checkout_lib}"
else
    for row in "${reader_home}/.config/ai-tools|the directory itself" "${reader_home}/.config/ai-tools/inner|a path in it" \
               "${reader_home}/.config|a directory holding it" "${reader_home}|the home, which holds it"; do
        out="$(reader_run "${row%%|*}")"
        [[ "${out}" == "overlap alpha ${reader_home}/.config/ai-tools|rc=0" ]] && pass "overlap: ${row#*|}" \
            || fail "overlap: ${row#*|}: $(_san "${out}")"
    done
    for row in "${reader_home}/.config/ai-tools-sibling|a sibling sharing the name's prefix" \
               "${reader_target}|a directory elsewhere"; do
        out="$(reader_run "${row%%|*}")"
        [[ "${out}" == "|rc=1" ]] && pass "no overlap: ${row#*|}" || fail "no overlap: ${row#*|}: $(_san "${out}")"
    done
    out="$(reader_run "${TESTDIR}/linked-config/ai-tools/p" linked)"
    [[ "${out}" == "overlap linked ${TESTDIR}/linked-config/ai-tools|rc=0" ]] \
        && pass "a configuration directory reached through a link the caller can follow is found where the link points" \
        || fail "the linked configuration: $(_san "${out}")"
    out="$(reader_run "${newline_config}/inner" newline)"
    [[ "${out}" == "overlap newline "*"|rc=0" ]] \
        && pass "a configuration directory whose real name ends in a line feed is found where the link points" \
        || fail "the line-feed configuration: $(_san "${out}")"
    out="$(reader_run "${TESTDIR}/real-config/inner" newline)"
    [[ "${out}" == "|rc=1" ]] \
        && pass "the sibling without the line feed is not read as that directory (the control a bare capture fails)" \
        || fail "the line-feed sibling: $(_san "${out}")"
    for row in "${stow_home}/.config|stow|the .config holding an ai-tools link whose destination is elsewhere" \
               "${TESTDIR}/stow-target|stow|the ai-tools link's destination" \
               "${inter_home}|inter|a home holding a .config link whose destination is elsewhere" \
               "${TESTDIR}/shared|bridged|a directory holding a link among the home's ancestors" \
               "${TESTDIR}/mid|bridged|a directory holding a link met inside another link's target"; do
        IFS='|' read -r row_path row_operator row_what <<<"${row}"
        out="$(reader_run "${row_path}" "${row_operator}")"
        [[ "${out}" == "overlap ${row_operator} "*"|rc=0" ]] && pass "overlap: ${row_what}" \
            || fail "overlap: ${row_what}: $(_san "${out}")"
    done
    # A readlink that did not run is a reading that is not known for every caller, the blocked one whose text ends
    # in the invoker's fallback reason included; the control is the same path read with readlink in place.
    mkdir -p "${TESTDIR}/no-readlink-bin"
    for tool in cut tr; do ln -s "$(command -v "${tool}")" "${TESTDIR}/no-readlink-bin/${tool}"; done
    [[ ! -e "${TESTDIR}/no-readlink-bin/readlink" ]] || fail "the fixture PATH holds a readlink"
    out="$(reader_run "${TESTDIR}/stow-target" stow)"
    if [[ "${out}" == "overlap stow "*"|rc=0" ]]; then
        pass "control: the link's destination is found with readlink in place"
    else
        fail "the readlink control: $(_san "${out}")"
    fi
    for row in "absent|a readlink absent from PATH" "blocked|a readlink bash could not execute (exit 126)"; do
        out="$(TESTDIR_BIN="${TESTDIR}/no-readlink-bin" READLINK_STUB="${row%%|*}" \
            reader_run "${TESTDIR}/stow-target" stow)"
        if [[ "${out}" == "unknown resolve alpha ${reader_home}/.config/ai-tools|rc=2" ]]; then
            pass "not known: ${row#*|}, not the rest read as written"
        else
            fail "not known: ${row#*|}: $(_san "${out}")"
        fi
    done
    for row in "${stow_home}/.config/other|stow|a directory beside the ai-tools link in .config" \
               "${stow_home}/projects|stow|a project in the home beside .config" \
               "${inter_home}/projects|inter|a project in the home beside the .config link" \
               "${TESTDIR}/shared/other|bridged|a directory beside the ancestor link"; do
        IFS='|' read -r row_path row_operator row_what <<<"${row}"
        out="$(reader_run "${row_path}" "${row_operator}")"
        [[ "${out}" == "|rc=1" ]] && pass "no overlap (control): ${row_what}" \
            || fail "no overlap (control): ${row_what}: $(_san "${out}")"
    done
    out="$(LIST="alpha absent" reader_run "${reader_target}")"
    [[ "${out}" == "|rc=1" ]] && pass "a name the account database does not hold is passed over" \
        || fail "an absent account: $(_san "${out}")"
    for row in "broken|a lookup that fails" "relative|a home that is not an absolute path"; do
        out="$(LIST="alpha ${row%%|*}" reader_run "${reader_target}")"
        [[ "${out}" == "unknown lookup ${row%%|*}|rc=2" ]] && pass "not known: ${row#*|}" \
            || fail "not known: ${row#*|}: $(_san "${out}")"
    done
    for row in "READ_STATUS=2|an operator.conf not read whole" "LIST_INVALID=1|a value the reader marks invalid" \
               "NO_CONF=1|conf.lib.sh not loaded"; do
        out="$(export "${row%%|*}"; reader_run "${reader_target}")"
        [[ "${out}" == "unknown list "* && "${out}" == *"|rc=2" ]] && pass "not known: ${row#*|}" \
            || fail "not known: ${row#*|}: $(_san "${out}")"
    done
    out="$(READ_STATUS=1 reader_run "${reader_home}/.config/ai-tools" alpha)"
    [[ "${out}" == "overlap alpha ${reader_home}/.config/ai-tools|rc=0" ]] \
        && pass "an absent OPERATORS key is an empty list, and an operator the caller names is still read" \
        || fail "an absent key: $(_san "${out}")"

    # The reason a failed readlink gives: only the text after the last `: ` decides, so a name carrying the words
    # of another reason does not change it, and a line of another shape gives none.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    classified="$("${BASH}" -c '
        source "$1"
        for readlink_stderr in "readlink: /home/op/.config: Invalid argument" \
                "readlink: /home/op/.config/ai-tools: No such file or directory" \
                "readlink: /srv/a: No such file or directory: Permission denied" \
                "readlink: /srv/a: Invalid argument: Not a directory" "no separator"; do
            printf "[%s]" "$(_ai_tools_safe_paths__get_error_reason "${readlink_stderr}")"
        done' _ "${checkout_lib}" 2>&1)"
    [[ "${classified}" == "[Invalid argument][No such file or directory][Permission denied][Not a directory][]" ]] \
        && pass "a failed readlink is read by its errno text alone, whatever the name carries" \
        || fail "the readlink reason: $(_san "${classified}")"

    # The refusal each record selects, through the assert: the code on a line of its own, and status 1.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    assert_out="$(env READER_HOME="${reader_home}" "${BASH}" -c '
        set -euo pipefail
        source "$1"
        ai_tools_conf__read_list() { local -n _reader_list="$1"; _reader_list=(alpha); ai_tools_conf__list_invalid=0; }
        getent() { printf "alpha:x:1:1::%s:/bin/bash\n" "${READER_HOME}"; }
        rc=0; ai_tools_safe_paths__assert_outside_operator_config "$2" "ACL grant" || rc=$?
        printf "rc=%s\n" "${rc}"
        rc=0; ai_tools_safe_paths__assert_outside_operator_config "$3" "ACL grant" || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${checkout_lib}" "${reader_home}/.config" "${reader_target}" 2>&1)"
    if grep -qx "MSG-U4F6" <<<"${assert_out}" && [[ "$(grep -c '^rc=' <<<"${assert_out}")" == 2 ]] \
            && [[ "$(grep '^rc=' <<<"${assert_out}" | tr '\n' ' ')" == "rc=1 rc=0 " ]]; then
        pass "the assert refuses an overlap under MSG-U4F6 with status 1, and passes a path elsewhere silently"
    else
        fail "the assert: $(_san "${assert_out}")"
    fi

    # Root, unconfined here: a component readlink reports absent is taken as written with the rest, a link is followed,
    # and a component under a regular file is a reading that is not known. In the handback domain a link the policy
    # does not let it read is not known too, which an unconfined run does not reach.
    if (( EUID == 0 )); then
        mkdir -p "${TESTDIR}/absent-home"
        file_home="${TESTDIR}/file-home"; mkdir -p "${file_home}"; : > "${file_home}/.config"
        link_home="${TESTDIR}/link-home"; mkdir -p "${link_home}" "${TESTDIR}/link-target"
        ln -s "${TESTDIR}/link-target" "${link_home}/.config"
        for row in "${TESTDIR}/absent-home|${TESTDIR}/absent-home/.config/ai-tools|overlap|a missing ~/.config read as written under a home that exists" \
                   "${link_home}|${TESTDIR}/link-target|overlap|a ~/.config link whose target holds no ai-tools, followed by root" \
                   "${file_home}|${file_home}/.config/ai-tools/p|unknown|a ~/.config that is a regular file"; do
            IFS='|' read -r row_home row_path row_want row_what <<<"${row}"
            out="$(READER_HOME="${row_home}" reader_run "${row_path}")"
            case "${row_want}" in
                overlap) [[ "${out}" == "overlap alpha "*"|rc=0" ]] ;;
                unknown) [[ "${out}" == "unknown resolve alpha ${row_home}/.config/ai-tools|rc=2" ]] ;;
            esac && pass "root: ${row_what}" || fail "root: ${row_what}: $(_san "${out}")"
        done
        # shellcheck disable=SC2016  # the inner shell expands these, not this one
        out="$(env READER_HOME="${file_home}" "${BASH}" -c '
            set -euo pipefail
            source "$1"
            ai_tools_conf__read_list() { local -n _reader_list="$1"; _reader_list=(alpha); ai_tools_conf__list_invalid=0; }
            getent() { printf "alpha:x:1:1::%s:/bin/bash\n" "${READER_HOME}"; }
            rc=0; ai_tools_safe_paths__assert_outside_operator_config "$2" relabel || rc=$?
            printf "rc=%s\n" "${rc}"
        ' _ "${checkout_lib}" "${reader_target}" 2>&1)"
        grep -qx "MSG-W9D7" <<<"${out}" && grep -qx "rc=1" <<<"${out}" \
            && pass "root: the assert refuses a reading only root makes under MSG-W9D7" \
            || fail "root: the unresolved reading's refusal: $(_san "${out}")"
    else
        skip "operator-configuration overlap as root" "the reading root makes needs root; run under sudo"
    fi
fi

finish
