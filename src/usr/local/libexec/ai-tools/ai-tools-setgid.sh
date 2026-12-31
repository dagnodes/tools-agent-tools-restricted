#!/usr/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/libexec/ai-tools/ai-tools-setgid
# Normalizes group ownership and the setgid bit on the directories of an approved project, so that files EITHER
# an operator OR the agent creates there are born in group @SANDBOX_GROUP@ -- the shared group both can read/write.
# setgid carries that group onto new files regardless of the creator's own group membership; the operator stays
# a NON-member of @SANDBOX_GROUP@ and reaches agent-written files through the named ACL entry instead
# (ownership-and-hooks.rule.md, ref-section-y9z4).
#
# Invoked as root two ways: by `atr projects claim` via operator `sudo` (the operator is not a SANDBOX_GROUP member,
# so changing the project's group needs root), and by the ai-tools-handback daemon when the SessionStart hook
# (session-hook.sh session-start) sends a SETGID request over the handback socket. The handback path runs
# IN ai_tools_handback_t (inherited from the daemon, no domain transition); the claim path runs as root
# in the operator's sudo context. The agent that triggers it cannot read the registry, so the project path it passes is
# UNTRUSTED: re-validated here against the same allow/exclude rules, and refused where it would start the walk inside
# a directory the walk skips (ownership-and-hooks.rule.md, ref-section-y9z4).
#
# Owner-only directories are the exception: the operator sealed them, so they are left out of the agent's group,
# the sandbox residue they carry is stripped, and their subtree is skipped with them -- see owner-only.lib.sh,
# which `ai-tools-{setfacl,lockdown,chown}` share. A directory whose ACL holds an entry for another account or group
# that the claim's mask would bring into effect, or whose ACL did not read, is left with its subtree too, its mode as it
# is (ownership-and-hooks.rule.md, ref-section-y9z4). The project's `.git` is left out too, whatever the skip list
# holds: sharing it is `ai-tools-setfacl --with-git`'s, behind the claim's own question. A project root the walk leaves
# exits 4 for an entry and 5 for an ACL that did not read, apart from a completed walk's 0, so the claim reports
# the step as not applied and why. A directory whose pin failed for a reason other than its absence, or whose chgrp,
# chmod g+s or strip of its sandbox residue did not take, does not take a later write, is counted once and takes a log
# line naming the step; the strip's own removals each narrow, so each is tried whatever another did, and the strip
# counts as one write. The walk finishes, and the count and a listing find did not complete each close it under a coded
# warning and exit 1.
#
# Idempotent: applies only the dirs that need it, safe to run every session start. One reader process answers the walk
# about each directory at its turn, and a directory it shows already in order is left without starting a program for it.
# Every other directory, and each one after a reader that failed, takes _safe_setgid, whose pinned reads alone decide
# a write, a skipped subtree or a count. The log holds the number of directories left so, and a warning where the reader
# stopped.
#
# Installed 750 root:root, so only root runs it. Its domain rule is ownership-and-hooks.rule.md.

set -euo pipefail

# The interpreter line and this PATH are the start every root helper shares (cli.rule.md, ref-section-g7c8).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Every disclosure this helper prints goes through warn, so the component prefix is stated once here instead of at each
# site. A leading message code (msg.lib.sh states the form) is printed on its own line ahead of the message, the shape
# tests/lib/harness.sh's assert_msg reads. Matched inline, since this helper reports before msg.lib.sh is loaded. Its
# refusals exit 3 at their own sites, so there is no status for a die() to carry. The code it printed is left
# in _warn_code, so a site that also RECORDS the situation passes the variable and the code literal stays at the emit
# call the reference index reads as its definition (messaging.rule.md).
_warn_code=""
warn() {
    local IFS=' ' code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    _warn_code="${code}"
    printf 'ai-tools-setgid: %s\n' "$*" >&2
}

readonly TARGET="${1:?usage: ai-tools-setgid <absolute-project-path>}"

# Operator-identity resolver (operator.lib.sh): resolves the operator that owns the project. A missing lib leaves
# ai_tools_operator__resolve_owner a fail-closed stub, so the tree is left untouched.
readonly OPERATOR_LIB="/usr/local/lib/ai-tools/operator.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/operator.lib.sh
source "${OPERATOR_LIB}" 2>/dev/null || ai_tools_operator__resolve_owner() { return 1; }
readonly GROUP="@SANDBOX_GROUP@"
# Two identities may legitimately hold a project tree's dirs: the resolved operator and the sandbox account. A directory
# belonging to a third party (root, another developer) is left untouched -- normalization must not pull a foreign dir
# into the agent's group -- and COUNTED, so a walk that normalized no directory is reported rather than silent;
# the project root hitting the guard is called out on its own, since it means the whole claim granted no access. Matched
# by numeric UID; PROJECTS_UID is the resolved operator (set by the owner resolution).
SANDBOX_UID="$(id -u "@SANDBOX_USER@" 2>/dev/null || echo -1)"
readonly SANDBOX_UID
# The sandbox group by number, the form the ACL reading compares a group entry in. A group that does not resolve leaves
# -1, which the reading refuses, so every directory is left as one whose ACL did not read.
_AI_TOOLS_SETGID__SANDBOX_GID="$(getent group "@SANDBOX_GROUP@" 2>/dev/null | cut -d: -f3)" || _AI_TOOLS_SETGID__SANDBOX_GID=""
[[ "${_AI_TOOLS_SETGID__SANDBOX_GID}" =~ ^[0-9]+$ ]] || _AI_TOOLS_SETGID__SANDBOX_GID=-1
readonly _AI_TOOLS_SETGID__SANDBOX_GID

# Shared leveled logger: journald (always) + the root-only file /var/log/ai-tools/setgid.log. Best-effort -- a no-op
# fallback keeps the helper working if the lib is missing.
AI_TOOLS_LOG_TAG="ai-tools-setgid"
AI_TOOLS_LOG_FILE="setgid.log"
readonly LOG_LIB="/usr/local/lib/ai-tools/log.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/log.lib.sh
if ! source "${LOG_LIB}" 2>/dev/null; then
    ai_tools_log__write() { :; }; ai_tools_log__debug() { :; }; ai_tools_log__info() { :; }
    ai_tools_log__warn() { :; }; ai_tools_log__error() { :; }
    ai_tools_log__structured() { :; }; ai_tools_log__coded() { :; }
fi

# Directory-skip selector from the shared library (single source of truth, also used by session-hook.sh
# through session-sweep.lib.sh; ai-tools-lockdown does not read it). A missing lib (broken install) leaves a stub
# that descends everywhere -- a slower but correct walk.
readonly SKIP_DIRS_LIB="/usr/local/lib/ai-tools/skip-dirs.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/skip-dirs.lib.sh
source "${SKIP_DIRS_LIB}" 2>/dev/null \
    || ai_tools_skip_dirs__build_find_expression() { AI_TOOLS_SKIP_DIRS__FIND_EXPRESSION=(); return 0; }

# Which paths the operator sealed, and what may be stripped from one (owner-only.lib.sh, the reference for the seal
# and the strip alike). Required and fail-closed like safe-paths.lib.sh: an unusable library must not leave this walk
# unable to recognize a sealed directory.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/owner-only.lib.sh
source /usr/local/lib/ai-tools/owner-only.lib.sh
if ! declare -F ai_tools_owner_only__is_owner_only >/dev/null 2>&1 \
        || ! declare -F ai_tools_owner_only__strip_sandbox_residue >/dev/null 2>&1; then
    # One library, one defect, one remedy, so this refusal shares its code with ai-tools-setfacl and ai-tools-lockdown:
    # it is DEFINED in ai-tools-setfacl and cited here from the format string below, which keeps one situation to one
    # definition (messaging.rule.md's twin rule).
    printf 'MSG-G4P4\nai-tools-setgid: FATAL: owner-only.lib.sh defines no owner-only guard\n' >&2
    exit 3
fi

# The reading of an entry for another account that the claim's mask would bring into effect
# (project-permissions.lib.sh), the one ai-tools-setfacl and the claim's scan decide from. Required: a walk without it
# does not tell a directory the claim leaves from one it opens, so the walk refuses here.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/project-permissions.lib.sh
source /usr/local/lib/ai-tools/project-permissions.lib.sh 2>/dev/null || true
if ! declare -F ai_tools_project_permissions__find_entry_gaining_permissions >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__get_exempt_group_id >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__read_operators_group_id >/dev/null 2>&1; then
    # The same library defect ai-tools-setfacl reports under this code, so the two helpers share it: it is DEFINED there
    # and cited here from a format string (messaging.rule.md's twin rule).
    printf 'MSG-D3E3\nai-tools-setgid: FATAL: project-permissions.lib.sh did not load -- no ACL reading to decide from\n' >&2
    exit 3
fi
# The operators group by number, whose entries the calculation passes over on a path under the clone area
# (ai_tools_project_permissions__get_exempt_group_id). A group that does not resolve leaves it empty,
# and the calculation then counts those entries on every directory, so more directories are left.
_AI_TOOLS_SETGID__OPERATORS_GROUP_ID=""
ai_tools_project_permissions__read_operators_group_id _AI_TOOLS_SETGID__OPERATORS_GROUP_ID || true
readonly _AI_TOOLS_SETGID__OPERATORS_GROUP_ID

# Protected-paths backstop (safe-paths.lib.sh): refuse to act on a system directory even when the allowlist includes it.
# See safe-paths.rule.md.
readonly SAFE_PATHS_LIB="/usr/local/lib/ai-tools/safe-paths.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/safe-paths.lib.sh
source "${SAFE_PATHS_LIB}"

# Canonicalise the argument; block symlink traversal of the path itself.
canonical="$(realpath -e "${TARGET}" 2>/dev/null)" || exit 0
[[ -d "${canonical}" ]] || exit 0
# Refuse the whole pass if the project root is a protected system directory.
ai_tools_safe_paths__assert_safe_target "${canonical}" "setgid normalization" || exit 3
# Refuse the whole pass if the root overlaps an enrolled operator's ~/.config/ai-tools, or that reading is not known,
# read as root (safe-paths.rule.md, ref-section-u8s7).
ai_tools_safe_paths__assert_outside_operator_config "${canonical}" "setgid normalization" || exit 3

# Resolve the operator that owns this project (operator.lib.sh); no owner -> exit without acting. The owner guard then
# acts only on dirs the resolved operator or the sandbox account hold.
ai_tools_operator__resolve_owner "${canonical}" || exit 0
readonly ALLOWLIST="${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}" PROJECTS_UID

# Shared config grammar (ai_tools_conf__parse_path_entry; see conf.lib.sh), the ONE parser the allowlist is read with --
# end-of-line comments, and quotes for a path carrying a space or a literal '#'. REQUIRED like safe-paths.lib.sh:
# the bare source under `set -e` aborts if it is missing, rather than leaving a bare filter that would mis-read an entry
# ai-tools-chown reads correctly, so a path this walk skips is one the handback still acts on. Include-guarded. Loaded
# ahead of the secret-name matcher, whose loader reads a '!' line with it.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/conf.lib.sh
source /usr/local/lib/ai-tools/conf.lib.sh

# Secret-name matcher (defense in depth): the walk skips a dir whose basename looks like a secret (e.g. .env)
# and that no '!' line in the operator's secret-patterns exempts, so a private dir is not exposed to the agent group
# when the operator did not '!'-exclude it. Loaded after the owner resolve, which names the operator's file
# (ai_tools_secret_patterns__load states what an earlier load reads). Fail-closed: a walk with no matcher would give
# the agent's group every directory the operator named, so a library that does not load and a present file the loader
# cannot read each refuse before the first change
# (secret-handling.rule.md).
readonly SECRET_PATTERNS_LIB="/usr/local/lib/ai-tools/secret-patterns.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/secret-patterns.lib.sh
if ! source "${SECRET_PATTERNS_LIB}" 2>/dev/null || ! declare -F ai_tools_secret_patterns__load >/dev/null 2>&1; then
    warn MSG-B3F5 "cannot load ${SECRET_PATTERNS_LIB}, which decides which directories are secrets -- no directory under ${canonical} was normalized; reinstall the ai-tools package"
    exit 3
fi
if ! ai_tools_secret_patterns__load; then
    warn "the operator's secret-patterns file is refused, as the line above states, so no directory under ${canonical} was normalized"
    exit 3
fi
# _ai_tools_setgid__is_secret_path <abs-path>: 0 for a secret-named directory no '!' line exempts
# (ai_tools_secret_patterns__is_secret_path), 1 otherwise. A match the library could not make ends the run with exit 1
# before the directory is normalized: read as "not secret" it would pull a secret-named directory into the agent's
# group.
_ai_tools_setgid__is_secret_path() {
    local -i secret_rc=0
    ai_tools_secret_patterns__is_secret_path "$1" || secret_rc=$?
    (( secret_rc <= 1 )) || { warn "the secret match failed (status ${secret_rc}) for $1 -- the walk stopped; reinstall ai-tools-base"; exit 1; }
    return "${secret_rc}"
}

# This run normalizes one project for one operator, so the operator and the project ride as per-run log context
# (logging.rule.md).
AI_TOOLS_LOG_OPERATOR="${PROJECTS_USER}"
AI_TOOLS_LOG_PROJECT="${canonical}"

declare -a allowed_directories=()
# shellcheck disable=SC2034  # filled and read through its name by the conf.lib.sh loader and matcher
declare -a exclusion_patterns=()
# The one read every reader of the registry makes (ai_tools_conf__load_allowlist, conf.lib.sh). A file that cannot be
# read, one whose exclusion the loader refuses (status 2), and one holding a line the grammar refuses (status 3) each
# leave both arrays empty, so the project is not allowed.
ai_tools_conf__load_allowlist "${ALLOWLIST}" allowed_directories exclusion_patterns || true

# _is_excluded <abs-path>: 0 if covered by a '!' or '%' line (ai_tools_conf__is_path_excluded, conf.lib.sh -- the match
# every reader of the registry makes).
#   A match the library could not make (a status other than 0 or 1, MSG-V9S2 on stderr) ends the run with exit 1
#   before the path is normalized: read as "not excluded" it would act on a path an exclusion covers.
_is_excluded() {
    local -i excluded_rc=0
    ai_tools_conf__is_path_excluded "$1" exclusion_patterns || excluded_rc=$?
    (( excluded_rc <= 1 )) || exit 1
    return "${excluded_rc}"
}

# _is_allowed <abs-path>: 0 if at or under an allowed directory.
_is_allowed() {
    local path="$1" d
    [[ "${#allowed_directories[@]}" -gt 0 ]] || return 1
    for d in "${allowed_directories[@]}"; do
        [[ "${path}" == "${d}" || "${path}" == "${d}/"* ]] && return 0
    done
    return 1
}

# The passed project root must itself be an allowed, non-excluded path.
_is_excluded "${canonical}" && exit 0
_is_allowed  "${canonical}" || exit 0

# _ai_tools_setgid__find_skipped_start_component: print "<directory>\t<reason>\t<kind>" for the first directory the walk
# skips, read from each allowed root covering the start down to the start, and return 1 where none is. <kind> is `entry`
# for another account's entry and `unread` for an ACL that did not read, the two reasons the walk itself leaves
# a directory for, and `other` for every other. A mode that does not read counts as a skip, since the seal it would show
# is not ruled out, and so does an ACL that does not read, since the entry it would show for another account
# is not ruled out either.
_ai_tools_setgid__find_skipped_start_component() {
    local root component rest segment mode acl_text entry owner_mask exempt_operators_group_id
    local -i secret_rc entry_search_status
    for root in "${allowed_directories[@]}"; do
        [[ "${canonical}" == "${root}" || "${canonical}" == "${root}/"* ]] || continue
        component="${root}" rest="${canonical#"${root}"}"
        while :; do
            if [[ "${component}" == "${root}/.git" ]]; then
                printf '%s\tthe project'"'"'s .git\tother\n' "${component}"; return 0
            fi
            # The classifier is called here rather than through _ai_tools_setgid__is_secret_path, whose exit would end
            # this command substitution alone and read as no skip; a match it could not make is a skip.
            secret_rc=0
            ai_tools_secret_patterns__is_secret_path "${component}" || secret_rc=$?
            if (( secret_rc == 0 )); then
                printf '%s\ta secret-named directory\tother\n' "${component}"; return 0
            elif (( secret_rc != 1 )); then
                printf '%s\ta directory whose secret match failed\tother\n' "${component}"; return 0
            fi
            if ! mode="$(stat -c '%a' -- "${component}" 2>/dev/null)"; then
                printf '%s\ta directory whose mode did not read\tother\n' "${component}"; return 0
            fi
            if ai_tools_owner_only__is_owner_only "${mode}"; then
                printf '%s\tan owner-only directory\tother\n' "${component}"; return 0
            fi
            entry_search_status=0
            if ! ai_tools_project_permissions__get_owner_permissions owner_mask "${mode}" \
                    || ! acl_text="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "${component}" \
                        2>/dev/null)" || [[ -z "${acl_text}" ]]; then
                entry_search_status=2
            else
                ai_tools_project_permissions__get_exempt_group_id exempt_operators_group_id "${component}" \
                    "${_AI_TOOLS_SETGID__OPERATORS_GROUP_ID}"
                ai_tools_project_permissions__find_entry_gaining_permissions entry "${acl_text}" "${owner_mask}" rwx \
                    "${PROJECTS_UID}" "${SANDBOX_UID}" "${_AI_TOOLS_SETGID__SANDBOX_GID}" "${exempt_operators_group_id}" \
                    || entry_search_status=$?
            fi
            if (( entry_search_status == 0 )); then
                printf '%s\ta directory holding another account'"'"'s ACL entry the claim'"'"'s mask would bring into effect (%s)\tentry\n' \
                    "${component}" "${entry}"; return 0
            elif (( entry_search_status != 1 )); then
                printf '%s\ta directory whose ACL did not read\tunread\n' "${component}"; return 0
            fi
            [[ -n "${rest}" ]] || break
            rest="${rest#/}" segment="${rest%%/*}"
            component="${component}/${segment}"
            if [[ "${rest}" == */* ]]; then rest="/${rest#*/}"; else rest=""; fi
        done
    done
    return 1
}
if skipped_start="$(_ai_tools_setgid__find_skipped_start_component)"; then
    skipped_component="${skipped_start%%$'\t'*}" skipped_rest="${skipped_start#*$'\t'}"
    skipped_reason="${skipped_rest%$'\t'*}" skipped_kind="${skipped_rest##*$'\t'}"
    warn MSG-J8R9 "refused the start ${canonical}: it is at or under ${skipped_component} (${skipped_reason}), which a walk from the project root skips -- no directory was normalized"
    ai_tools_log__coded warning "${_warn_code}" \
        "refused the start ${canonical}: at or under ${skipped_component} (${skipped_reason})" \
        "AI_TOOLS_RESULT=refused"
    # A start the walk itself would leave, a claim's project root among them, takes the walk's status for a left root,
    # so the claim reports the step as not applied and why.
    if [[ "${skipped_component}" == "${canonical}" && "${skipped_kind}" == entry ]]; then exit 4; fi
    if [[ "${skipped_component}" == "${canonical}" && "${skipped_kind}" == unread ]]; then exit 5; fi
    exit 3
fi

# _safe_setgid <dir>: chgrp GROUP (only if it differs) and ensure the setgid bit, TOCTOU-safe. The agent is
# a group-writer on project dirs and could swap a subdir for a symlink between the find that enumerates it and the chmod
# that acts on it; chmod/chgrp would then follow the symlink and act on an arbitrary directory as root. Pin the inode
# with an open fd and operate through /proc/self/fd, re-checking it is still the same directory, at <dir>
# (ai_tools_safe_paths__is_pinned_fd_at_path, safe-paths.lib.sh). Mirrors ai-tools-chown's pinned-fd apply. Returns 0
# for a directory normalized or already in order, 2 for an owner-only one, with _AI_TOOLS_SETGID__STRIP_FAILED true
# where a removal of its sandbox residue did not take, 3 for one a third party holds, 4 for one left for another
# account's entry, with the entry in _AI_TOOLS_SETGID__LEFT_ENTRY, 5 for one whose ACL did not read, 9 for one gone
# at the pin, a confirmed absence (ai_tools_safe_paths__is_path_absent), and 1 for a pin that failed for any other
# reason and for a chgrp or a chmod g+s that did not take, with the operation in _AI_TOOLS_SETGID__FAILED_OPERATION.
# A chgrp that did not take ends the call ahead of the chmod.
_AI_TOOLS_SETGID__LEFT_ENTRY="" _AI_TOOLS_SETGID__FAILED_OPERATION="" _AI_TOOLS_SETGID__STRIP_FAILED=false
_safe_setgid() {
    local dir="$1" expect_ident owner_uid fd got_ident got_ftype got_uid got_grp got_mode
    _AI_TOOLS_SETGID__FAILED_OPERATION="the pin" _AI_TOOLS_SETGID__STRIP_FAILED=false
    read -r expect_ident owner_uid < <(stat -c '%d:%i %u' "${dir}" 2>/dev/null) \
        || { ai_tools_safe_paths__is_path_absent "${dir}" && return 9; return 1; }
    # Owner guard: only the projects user's or the sandbox account's own dirs are eligible (re-verified TOCTOU-safe
    # on the pinned inode); skip anything else. Return 3, not 1, so the walk can tell a third-party owner from a stat
    # failure and report it. Without that split, a walk whose every directory was foreign-owned reports the same as one
    # that had no directory to touch.
    [[ "${owner_uid}" == "${PROJECTS_UID}" || "${owner_uid}" == "${SANDBOX_UID}" ]] || return 3

    { exec {fd}< "${dir}"; } 2>/dev/null || { ai_tools_safe_paths__is_path_absent "${dir}" && return 9; return 1; }
    # %u/%G/%a BEFORE %F so the multi-word %F ("directory") stays the last field, in the C locale, since sudo passes
    # the caller's LANG and LC_* through and stat translates the type name.
    read -r got_ident got_uid got_grp got_mode got_ftype \
        < <(LC_ALL=C stat -L -c '%d:%i %u %G %a %F' "/proc/self/fd/${fd}" 2>/dev/null) \
        || { exec {fd}<&-; return 1; }
    if [[ "${got_ftype}" != "directory" || "${got_ident}" != "${expect_ident}" ]]; then
        exec {fd}<&-
        return 1
    fi
    ai_tools_safe_paths__is_pinned_fd_at_path "${fd}" "${dir}" \
        || { exec {fd}<&-; ai_tools_safe_paths__is_path_absent "${dir}" && return 9; return 1; }
    # Owner guard (checked on the pinned inode, TOCTOU-safe): only the projects user's or the sandbox account's own dirs
    # are eligible; anything else is left untouched and reported (3, as for a refused path).
    if [[ "${got_uid}" != "${PROJECTS_UID}" && "${got_uid}" != "${SANDBOX_UID}" ]]; then
        exec {fd}<&-
        return 3
    fi
    # Group and mode come from the pinned inode, so the seal decision and the strip act on the same directory
    # the mutation would. A sealed dir is left out of the agent's group and its residue stripped (owner-only.lib.sh);
    # returning 2 tells the walk to skip its subtree too, and a removal of the residue that did not take is a write
    # that failed.
    if ai_tools_owner_only__is_owner_only "${got_mode}"; then
        if ai_tools_owner_only__strip_sandbox_residue "${fd}" directory "${got_grp}" "${got_mode}" \
                "${PROJECTS_GROUP:-}"; then
            ai_tools_log__structured info \
                "sealed ${dir} (owner-only; stripped ${AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS[*]})" \
                "AI_TOOLS_PATH=${dir}"
        fi
        if (( ${#AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED[@]} )); then
            _AI_TOOLS_SETGID__STRIP_FAILED=true
            _AI_TOOLS_SETGID__FAILED_OPERATION="the strip of its sandbox residue (${AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED[*]})"
        fi
        exec {fd}<&-
        return 2
    fi
    # Another account's entry, read from the pinned inode ahead of the return for a directory already in order,
    # against the masks ai-tools-setfacl writes, the owner's permissions and a default `rwx`
    # (ai_tools_project_permissions__find_entry_gaining_permissions): the claim leaves such a directory, and one
    # whose ACL did not read, out of the agent's group with its subtree, and does not write a mode, since the bits
    # for other accounts are ai-tools-setfacl's to remove.
    local acl_text="" entry_search_status=0 owner_mask="" exempt_operators_group_id=""
    _AI_TOOLS_SETGID__LEFT_ENTRY=""
    ai_tools_project_permissions__get_exempt_group_id exempt_operators_group_id "${dir}" \
        "${_AI_TOOLS_SETGID__OPERATORS_GROUP_ID}"
    if ! ai_tools_project_permissions__get_owner_permissions owner_mask "${got_mode}" \
            || ! acl_text="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "/proc/self/fd/${fd}" \
                2>/dev/null)" || [[ -z "${acl_text}" ]]; then
        entry_search_status=2
    else
        ai_tools_project_permissions__find_entry_gaining_permissions _AI_TOOLS_SETGID__LEFT_ENTRY "${acl_text}" \
            "${owner_mask}" rwx "${PROJECTS_UID}" "${SANDBOX_UID}" "${_AI_TOOLS_SETGID__SANDBOX_GID}" \
            "${exempt_operators_group_id}" || entry_search_status=$?
    fi
    if (( entry_search_status != 1 )); then
        exec {fd}<&-
        (( entry_search_status == 0 )) && return 4
        return 5
    fi
    # No work to do when already group GROUP and already setgid.
    if [[ "${got_grp}" == "${GROUP}" ]] && (( (8#${got_mode} & 02000) != 0 )); then
        exec {fd}<&-
        return 0
    fi
    local regrouped=0
    if [[ "${got_grp}" != "${GROUP}" ]]; then
        _AI_TOOLS_SETGID__FAILED_OPERATION="chgrp"
        chgrp -- "${GROUP}" "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
        regrouped=1
    fi
    _AI_TOOLS_SETGID__FAILED_OPERATION="chmod g+s"
    chmod -- g+s "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
    exec {fd}<&-
    _AI_TOOLS_SETGID__FAILED_OPERATION=""
    # Record the change once both writes took (the return for a directory in order stays silent).
    if (( regrouped )); then
        ai_tools_log__structured info "normalized ${dir} (group ${got_grp} -> ${GROUP}, +setgid)" \
            "AI_TOOLS_PATH=${dir}"
    else
        ai_tools_log__structured info "normalized ${dir} (+setgid)" "AI_TOOLS_PATH=${dir}"
    fi
    return 0
}

# _ai_tools_setgid__record_failed_directory <dir> -- log that a write on <dir> did not take, naming the operation
# _safe_setgid left in _AI_TOOLS_SETGID__FAILED_OPERATION. The walk counts the directory once.
_ai_tools_setgid__record_failed_directory() {
    ai_tools_log__structured warning "${_AI_TOOLS_SETGID__FAILED_OPERATION} did not take on $1" \
        "AI_TOOLS_PATH=$1" "AI_TOOLS_RESULT=failed"
}

# _ai_tools_setgid__is_directory_in_order <dir> <kind> <path> <type> <mode> <uid> <gid> <acl-text>: 0 where the record
# the directory reader answered for <dir>, its fields in the order it writes them, shows the one state _safe_setgid
# returns 0 for without a write: a directory held by the operator or the sandbox account, in the sandbox group
# with the setgid bit, not owner-only, whose ACL does not hold an entry the claim's masks would bring into effect. 1
# for every other record, an `unread` one and an ACL text that does not parse among them. The status
# of ai_tools_project_permissions__find_entry_gaining_permissions is kept for the first distinct inputs, since
# the directories of a claimed tree share one ACL.
declare -A _AI_TOOLS_SETGID__ACL_STATUSES=()
readonly _AI_TOOLS_SETGID__ACL_STATUS_LIMIT=64
_ai_tools_setgid__is_directory_in_order() {
    local dir="$1" kind="$2" path="$3" type="$4" mode="$5" uid="$6" gid="$7" acl_text="$8"
    local owner_mask="" exempt_group_id="" entry="" inputs
    local -i entry_search_status=0
    [[ "${kind}" == acl && "${path}" == "${dir}" && "${type}" == d ]] || return 1
    [[ "${uid}" == "${PROJECTS_UID}" || "${uid}" == "${SANDBOX_UID}" ]] || return 1
    [[ "${gid}" == "${_AI_TOOLS_SETGID__SANDBOX_GID}" ]] || return 1
    ai_tools_project_permissions__get_owner_permissions owner_mask "${mode}" || return 1
    (( (8#${mode} & 02000) != 0 )) || return 1
    ! ai_tools_owner_only__is_owner_only "${mode}" || return 1
    ai_tools_project_permissions__get_exempt_group_id exempt_group_id "${dir}" \
        "${_AI_TOOLS_SETGID__OPERATORS_GROUP_ID}" || return 1
    inputs="${owner_mask}:${exempt_group_id}:${acl_text}"
    if [[ -n "${_AI_TOOLS_SETGID__ACL_STATUSES[${inputs}]+set}" ]]; then
        entry_search_status="${_AI_TOOLS_SETGID__ACL_STATUSES[${inputs}]}"
    else
        ai_tools_project_permissions__find_entry_gaining_permissions entry "${acl_text}" "${owner_mask}" rwx \
            "${PROJECTS_UID}" "${SANDBOX_UID}" "${_AI_TOOLS_SETGID__SANDBOX_GID}" "${exempt_group_id}" \
            || entry_search_status=$?
        if (( ${#_AI_TOOLS_SETGID__ACL_STATUSES[@]} < _AI_TOOLS_SETGID__ACL_STATUS_LIMIT )); then
            _AI_TOOLS_SETGID__ACL_STATUSES["${inputs}"]="${entry_search_status}"
        fi
    fi
    (( entry_search_status == 1 ))
}

# ── The directory reader ─────────────────────────────────────────────────────────────────────────────────────────────
# One process for the run (ai_tools_project_permissions__read_directory_acl_records) answers the walk about each
# directory at its turn, over the two pipes of a coprocess, so a directory already in order is left without starting
# a program. The walk asks for one record and reads it whole before the next, and every way the reader can fail ends its
# use for the run: that directory and each later one takes _safe_setgid.
#
# The descriptors are the walk's own, both empty while no reader is in use.
_AI_TOOLS_SETGID__REQUEST_FD="" _AI_TOOLS_SETGID__ANSWER_FD=""
_AI_TOOLS_SETGID__READER_FAILURE=""
declare -a _AI_TOOLS_SETGID__RECORD=()
# The longest path asked about, and the bound of each field of a record in bytes: one past the longest value the reader
# writes there. A request within this length fits the pipe, which holds one request at a time, so the write
# does not block on a reader that has stopped reading.
readonly _AI_TOOLS_SETGID__PATH_LIMIT=4096
readonly -a _AI_TOOLS_SETGID__FIELD_BOUNDS=( 7 4097 2 5 11 11 4097 )
# How long one record may take, in hundredths of a second.
readonly _AI_TOOLS_SETGID__RECORD_TIME=500
# The control bytes, listed rather than written as a range or a class, whose members the caller's locale decides.
readonly _AI_TOOLS_SETGID__CONTROL_BYTES=$'\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177'

# _ai_tools_setgid__read_uptime <output-variable>: set <output-variable> to the hundredths of a second since boot
# and return 0, or return 1 where /proc/uptime does not read. A change of the host's clock does not move it.
_ai_tools_setgid__read_uptime() {
    local -n _uptime_out="$1"
    local _uptime_text=""
    _uptime_out=0
    { IFS=' ' LC_ALL=C read -r _uptime_text _ < /proc/uptime; } 2>/dev/null || return 1
    [[ "${_uptime_text}" =~ ^[0-9]+\.[0-9][0-9]$ ]] || return 1
    _uptime_out=$(( 10#${_uptime_text/./} ))
}

# _ai_tools_setgid__start_directory_reader: start the reader for this run's project and return 0. Returns 1
# with no reader in use where the library does not define it, /proc/uptime does not read or the coprocess did not start.
# Called in the subshell that walks, since bash does not hand a coprocess's descriptors to a subshell. The two are
# duplicated and the coprocess's own closed at once: bash unsets the array when the coprocess exits, and a request
# descriptor left open keeps the reader from its end of input. The reader's stderr is discarded and its job disowned,
# since the handback daemon relays this helper's stderr to the session, bash's report of a killed job included.
_ai_tools_setgid__start_directory_reader() {
    local answer_source request_source
    local -i now
    declare -F ai_tools_project_permissions__read_directory_acl_records >/dev/null 2>&1 || return 1
    _ai_tools_setgid__read_uptime now || return 1
    { coproc _AI_TOOLS_SETGID__READER {
        ai_tools_project_permissions__read_directory_acl_records "${canonical}"; } 2>/dev/null
    } 2>/dev/null || return 1
    answer_source="${_AI_TOOLS_SETGID__READER[0]-}" request_source="${_AI_TOOLS_SETGID__READER[1]-}"
    disown "${_AI_TOOLS_SETGID__READER_PID-}" 2>/dev/null || true
    [[ -n "${answer_source}" && -n "${request_source}" ]] || return 1
    { exec {_AI_TOOLS_SETGID__ANSWER_FD}<&"${answer_source}"; } 2>/dev/null || _AI_TOOLS_SETGID__ANSWER_FD=""
    { exec {_AI_TOOLS_SETGID__REQUEST_FD}>&"${request_source}"; } 2>/dev/null || _AI_TOOLS_SETGID__REQUEST_FD=""
    { exec {answer_source}<&- {request_source}>&-; } 2>/dev/null || true
    [[ -z "${_AI_TOOLS_SETGID__ANSWER_FD}" || -z "${_AI_TOOLS_SETGID__REQUEST_FD}" ]] || return 0
    _ai_tools_setgid__close_directory_reader
    return 1
}

# _ai_tools_setgid__close_directory_reader: close the walk's two descriptors, which gives the reader its end of input.
_ai_tools_setgid__close_directory_reader() {
    [[ -z "${_AI_TOOLS_SETGID__REQUEST_FD}" ]] || exec {_AI_TOOLS_SETGID__REQUEST_FD}>&-
    [[ -z "${_AI_TOOLS_SETGID__ANSWER_FD}" ]] || exec {_AI_TOOLS_SETGID__ANSWER_FD}<&-
    _AI_TOOLS_SETGID__REQUEST_FD="" _AI_TOOLS_SETGID__ANSWER_FD=""
}

# _ai_tools_setgid__stop_directory_reader <dir>: end the reader's use for the run, at the directory whose record
# did not come, and log why (_AI_TOOLS_SETGID__READER_FAILURE). SIGTERM is the signal the handback domain's policy
# grants on itself, and it is sent only while bash holds the reader's PID, so a PID the kernel gave to another process
# is not signalled. The walk does not wait for the reader.
_ai_tools_setgid__stop_directory_reader() {
    _ai_tools_setgid__close_directory_reader
    if [[ -n "${_AI_TOOLS_SETGID__READER_PID-}" ]]; then
        { kill -TERM "${_AI_TOOLS_SETGID__READER_PID-}"; } 2>/dev/null || true
    fi
    ai_tools_log__structured warning \
        "the directory reader stopped at $1 (${_AI_TOOLS_SETGID__READER_FAILURE}): this directory and each later one were read without it" \
        "AI_TOOLS_PATH=$1"
}

# _ai_tools_setgid__can_ask_directory_reader <dir>: 0 where a reader is in use and <dir> is a path it is asked
# about: within _AI_TOOLS_SETGID__PATH_LIMIT bytes and without a control byte.
_ai_tools_setgid__can_ask_directory_reader() {
    local -i byte_count=0
    [[ -n "${_AI_TOOLS_SETGID__REQUEST_FD}" ]] || return 1
    [[ "$1" != *["${_AI_TOOLS_SETGID__CONTROL_BYTES}"]* ]] || return 1
    printf -v _ '%s%n' "$1" byte_count
    (( byte_count <= _AI_TOOLS_SETGID__PATH_LIMIT ))
}

# _ai_tools_setgid__read_directory_record <dir>: ask the reader about <dir> and set _AI_TOOLS_SETGID__RECORD
# to the fields of its record. Returns 1 with _AI_TOOLS_SETGID__READER_FAILURE naming why where the request
# was not written, the record did not come whole within _AI_TOOLS_SETGID__RECORD_TIME, or it is for another path.
# SIGPIPE is ignored for the write alone, so a reader that exited fails it with a status and no program the walk starts
# inherits the ignore. A field that fills its bound has its rest still in the pipe, so the record is not whole.
_ai_tools_setgid__read_directory_record() {
    local field bound timeout
    local -i now deadline remaining byte_count read_status write_status=0
    _AI_TOOLS_SETGID__RECORD=() _AI_TOOLS_SETGID__READER_FAILURE="the time since boot did not read"
    _ai_tools_setgid__read_uptime now || return 1
    deadline=$(( now + _AI_TOOLS_SETGID__RECORD_TIME ))
    trap '' PIPE
    { printf '%s\0' "$1" >&"${_AI_TOOLS_SETGID__REQUEST_FD}"; } 2>/dev/null || write_status=$?
    trap - PIPE
    if (( write_status != 0 )); then
        _AI_TOOLS_SETGID__READER_FAILURE="it did not take the request"; return 1
    fi
    for bound in "${_AI_TOOLS_SETGID__FIELD_BOUNDS[@]}"; do
        remaining=$(( deadline - now ))
        if (( remaining <= 0 )); then _AI_TOOLS_SETGID__READER_FAILURE="its answer did not come in time"; return 1; fi
        printf -v timeout '%d.%02d' "$(( remaining / 100 ))" "$(( remaining % 100 ))"
        field="" read_status=0
        IFS= LC_ALL=C read -r -d '' -n "${bound}" -t "${timeout}" -u "${_AI_TOOLS_SETGID__ANSWER_FD}" field \
            2>/dev/null || read_status=$?
        if (( read_status > 128 )); then
            _AI_TOOLS_SETGID__READER_FAILURE="its answer did not come in time"; return 1
        elif (( read_status != 0 )); then
            _AI_TOOLS_SETGID__READER_FAILURE="it ended ahead of a whole answer"; return 1
        fi
        printf -v _ '%s%n' "${field}" byte_count
        if (( byte_count >= bound )); then
            _AI_TOOLS_SETGID__READER_FAILURE="its answer is over its length"; return 1
        fi
        _AI_TOOLS_SETGID__RECORD+=( "${field}" )
        _AI_TOOLS_SETGID__READER_FAILURE="the time since boot did not read"
        _ai_tools_setgid__read_uptime now || return 1
    done
    if [[ "${_AI_TOOLS_SETGID__RECORD[1]}" != "$1" ]]; then
        _AI_TOOLS_SETGID__READER_FAILURE="it answered for another path"; return 1
    fi
    _AI_TOOLS_SETGID__READER_FAILURE=""
}

# Walk the project's directories (skipping heavy trees, one filesystem) and normalize each. find emits a dir before its
# contents (pre-order), so when a dir is '!'-excluded or secret-named we record it as a skip-prefix and skip its whole
# subtree -- never flipping the group anywhere under a private/secret dir. The listing closes its stream with an end
# record carrying find's status and the first line it wrote to stderr, as ai-tools-setfacl's does:
# `-ignore_readdir_race` keeps a directory removed between the directory read and its stat from failing the listing,
# and any other non-zero status is a listing that did not complete. Every path is absolute, so the first field
# that is not one is the record.
#
# A directory each of those tests passed on is asked about first, and left where its record shows it already in order.
# Every other one takes _safe_setgid, whose own reads of the pinned directory decide each write, skipped subtree
# and count, so a record leaves a directory alone and does not select a change.
ai_tools_skip_dirs__build_find_expression setgid '' "${canonical}"
declare -a expr=( "${canonical}" -ignore_readdir_race -xdev "${AI_TOOLS_SKIP_DIRS__FIND_EXPRESSION[@]}" -type d -print0 )
declare -i walk_status=0

{ listing_status=0 listing_error=""
  listing_error="$(find "${expr[@]}" 2>&1 >&3)" || listing_status=$?
  printf 'end\0%d\0%s\0' "${listing_status}" "${listing_error%%$'\n'*}"; } 3>&1 \
    | { declare -a skip=()
        _under_skip() { local p; for p in "${skip[@]:-}"; do
            [[ -n "${p}" && ( "$1" == "${p}" || "$1" == "${p}/"* ) ]] && return 0; done; return 1; }
        declare -i sealed=0 foreign=0 thirdparty=0 rc=0 left_entry=0 left_unread=0 failed=0 passed_over=0
        declare root_thirdparty=false root_left_status=0 listing_end="" listing_error=""
        _ai_tools_setgid__start_directory_reader || true
        while IFS= LC_ALL=C read -r -d '' d; do
            if [[ "${d}" != /* ]]; then
                if [[ "${d}" == end ]]; then
                    IFS= LC_ALL=C read -r -d '' listing_end || listing_end=""
                    IFS= LC_ALL=C read -r -d '' listing_error || listing_error=""
                fi
                break
            fi
            _under_skip "${d}" && continue
            # The project's `.git` is ai-tools-setfacl `--with-git`'s alone, the share the claim asks about: pruned here
            # whatever the skip list holds, since an operator may clear SKIP_VCS_DIRS and a skip list that did not load
            # is empty.
            if [[ "${d}" == "${canonical}/.git" ]]; then skip+=("${d}"); continue; fi
            if _is_excluded "${d}" || _ai_tools_setgid__is_secret_path "${d}"; then
                skip+=("${d}"); continue
            fi
            if _ai_tools_setgid__can_ask_directory_reader "${d}"; then
                if ! _ai_tools_setgid__read_directory_record "${d}"; then
                    _ai_tools_setgid__stop_directory_reader "${d}"
                elif _ai_tools_setgid__is_directory_in_order "${d}" "${_AI_TOOLS_SETGID__RECORD[@]}"; then
                    passed_over=$(( passed_over + 1 )); continue
                fi
            fi
            rc=0; _safe_setgid "${d}" || rc=$?
            if (( rc == 1 )); then
                failed=$(( failed + 1 )); _ai_tools_setgid__record_failed_directory "${d}"
            elif (( rc == 2 )); then
                skip+=("${d}")          # a sealed dir takes its subtree with it
                if ${_AI_TOOLS_SETGID__STRIP_FAILED}; then
                    failed=$(( failed + 1 )); _ai_tools_setgid__record_failed_directory "${d}"
                else
                    sealed=$(( sealed + 1 ))
                fi
                if (( ${AI_TOOLS_OWNER_ONLY__RESIDUE_SURFACE:-0} )); then foreign=$(( foreign + 1 )); fi
            elif (( rc == 3 )); then
                thirdparty=$(( thirdparty + 1 ))
                # The project ROOT is the case that decides whether the claim did anything at all: every directory
                # under it inherits neither, so the agent cannot enter the tree. Called out separately from the count
                # for that reason.
                [[ "${d}" == "${canonical}" ]] && root_thirdparty=true
            elif (( rc == 4 || rc == 5 )); then
                skip+=("${d}")          # a left dir takes its subtree with it, as a sealed one does
                [[ "${d}" != "${canonical}" ]] || root_left_status="${rc}"
                if (( rc == 4 )); then
                    left_entry=$(( left_entry + 1 ))
                    ai_tools_log__structured info "left ${d} for ${_AI_TOOLS_SETGID__LEFT_ENTRY}" "AI_TOOLS_PATH=${d}"
                else
                    left_unread=$(( left_unread + 1 ))
                    ai_tools_log__structured info "left ${d}: its ACL did not read" "AI_TOOLS_PATH=${d}"
                fi
            fi
        done
        _ai_tools_setgid__close_directory_reader
        # The counts are local to this subshell (pipe); report them here.
        ai_tools_log__structured info "directories already in order under ${canonical}: ${passed_over}" \
            "AI_TOOLS_PATH=${canonical}"
        if (( sealed )); then
            ai_tools_log__structured info \
                "left ${sealed} owner-only path(s) under ${canonical} out of the agent's reach"
        fi
        # Surfaced, never silent: the owner guard is the one skip that can leave a claim having granted NO ACCESS AT ALL
        # while every other step succeeds -- an operator-owned tree claimed for a different operator hits it on every
        # directory. A count on stderr is what turns that from an invisible no-op into something the claim can report.
        if (( thirdparty )); then
            if ${root_thirdparty}; then
                warn MSG-V6Q7 "the project directory itself is owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@ -- nothing was normalized, and the agent gets no access to this tree"
            else
                warn MSG-B9V2 "left ${thirdparty} director(ies) owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@ untouched -- the agent gets no access to them"
            fi
            # The record carries the code the operator was shown, so a query selects the situation by its code while
            # the count and the path stay in the text.
            ai_tools_log__coded warning "${_warn_code}" \
                "left ${thirdparty} director(ies) under ${canonical} untouched: owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@"
        fi
        if (( left_entry )); then
            left_directories="${left_entry} directories"; (( left_entry != 1 )) || left_directories="1 directory"
            warn MSG-R9N6 "skipped group and setgid changes on ${left_directories} and their contents -- raising the ACL mask would give another account or group additional permissions"
            ai_tools_log__coded warning "${_warn_code}" \
                "skipped group and setgid changes on ${left_directories} under ${canonical} for a conflicting ACL entry"
        fi
        if (( left_unread )); then
            left_directories="${left_unread} directories"; (( left_unread != 1 )) || left_directories="1 directory"
            warn MSG-E2V9 "skipped group and setgid changes on ${left_directories} and their contents -- their ACLs could not be verified"
            ai_tools_log__coded warning "${_warn_code}" \
                "skipped group and setgid changes on ${left_directories} under ${canonical} whose ACLs could not be verified"
        fi
        # Surfaced, never silent: a setgid the operator may have set on purpose is the one piece of residue this walk
        # declines to remove, so the operator has to hear that it stayed.
        if (( foreign )); then
            warn MSG-Z3B9 "kept the setgid bit on ${foreign} owner-only director(ies) grouped to a third party -- clear it yourself with: chmod g-s <dir>"
            ai_tools_log__coded warning "${_warn_code}" \
                "left a third-party setgid bit on ${foreign} owner-only path(s) under ${canonical}"
        fi
        if (( failed )); then
            failed_directories="${failed} directories"; (( failed != 1 )) || failed_directories="1 directory"
            warn MSG-N4Y8 "group or setgid changes failed on ${failed_directories}. Other directories may have been updated."
            printf 'See /var/log/ai-tools/%s for the affected directories and failed operations.\n' "${AI_TOOLS_LOG_FILE}" >&2
            ai_tools_log__coded warning "${_warn_code}" \
                "group or setgid changes failed on ${failed_directories} under ${canonical}" "AI_TOOLS_RESULT=failed"
        fi
        # find's first stderr line is printed through log.lib.sh's sanitizer alone, since it carries a path's name.
        if [[ "${listing_end}" != 0 ]]; then
            warn MSG-J5G5 "could not finish scanning project directories (find exited ${listing_end:-without a status})."
            ai_tools_log__coded warning "${_warn_code}" \
                "could not finish scanning ${canonical} (find exited ${listing_end:-without a status})${listing_error:+: ${listing_error}}" \
                "AI_TOOLS_RESULT=failed"
            if [[ -n "${listing_error}" ]] && declare -F ai_tools_log__sanitize >/dev/null 2>&1; then
                printf '  %s\n' "$(ai_tools_log__sanitize "${listing_error}")" >&2
                printf 'Some directories may have been skipped. Check the error.\n' >&2
            else
                printf 'Some directories may have been skipped.\n' >&2
            fi
        fi
        # The counts are this subshell's, so a project root the walk left reaches the run as the status: 10
        # for an entry, 12 for an ACL that did not read, ahead of 13 for a directory the walk could not write
        # or a listing that did not complete.
        if (( root_left_status == 4 )); then exit 10; fi
        if (( root_left_status == 5 )); then exit 12; fi
        if (( failed )) || [[ "${listing_end}" != 0 ]]; then exit 13; fi
      } || walk_status=$?

# The walk's status: 10 and 12 where it left the project root, 13 where it could not write a directory or its listing
# did not complete, and any other where a match the libraries could not make stopped it.
if (( walk_status == 10 )); then exit 4; fi
if (( walk_status == 12 )); then exit 5; fi
if (( walk_status != 0 )); then exit 1; fi
exit 0
