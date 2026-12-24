#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/owner-only.lib.sh
# Which paths the operator sealed, what a claim may remove from one, the lock that seals one, and whether a path is
# locked to the operator. Shared by every helper that walks a claimed tree -- ai-tools-setgid, ai-tools-setfacl,
# ai-tools-lockdown, ai-tools-chown -- and by ai-tools-secrets, so the seal, the strip and the lock have one definition
# between them.
#
# An owner-only path -- a mode that grants neither group nor other bits (0600, 0700) -- is the operator's standing
# decision to keep it out of the sandbox account's reach. A claim honours it: ai_tools_owner_only__is_owner_only reports
# the path sealed, and each walk then skips it without descending, so every path beneath a sealed directory is left
# alone as well.
#
# The mode alone does not hold, because setgid and default-ACL inheritance act at CREATE time: a
# path born inside a claimed tree already carries group @SANDBOX_GROUP@, the setgid bit and the
# project's default ACL, and a later chmod only masks them. Widening the mode once re-activates
# the lot. So sealing also strips that residue -- exactly what the sandbox put there:
#   * the group:@SANDBOX_GROUP@ ACL entries, access and default
#   * the setgid bit on a DIRECTORY grouped to the sandbox account or to the operator
#   * the group owner, when it is @SANDBOX_GROUP@, moved to the operator's own group
# Everything else is left as found: mode bits, ownership, setuid/setgid on files, and every other
# ACL entry -- including the operator's own user:<operator> grant and the traverse-only
# u:@SANDBOX_USER@:--x that claim's reachability opt-in places on ancestors.
#
# `setfacl -n` is load-bearing. Without it setfacl recalculates the mask from the entries that remain, so on a sealed
# 0600 file still carrying user:<operator>:rwX the mask rises to rwx and the file lands 0670 -- a strip that grants.
# With `-n` the mode is bit-for-bit unchanged.
#
# A setgid bit whose group is neither the sandbox account's nor the operator's is left alone and reported instead:
# an operator may have set it deliberately, and this walk runs with no terminal to ask on. Surfacing it is the caller's
# job -- the strip only records it in
# AI_TOOLS_OWNER_ONLY__RESIDUE_SURFACE.

if [[ -n "${_AI_TOOLS_OWNER_ONLY__LOADED:-}" ]]; then
    return 0
fi
readonly _AI_TOOLS_OWNER_ONLY__LOADED=1

# The sandbox group, substituted at install. Every arm of the strip is keyed on it, so a tree that never met a claim
# has no residue to strip.
readonly AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP="@SANDBOX_GROUP@"

# ai_tools_owner_only__is_owner_only <octal-mode>: 0 when the mode grants neither group nor other bits. An empty
# or unparseable mode reads as sealed, so a path whose stat failed is skipped by the walkers rather than granted.
ai_tools_owner_only__is_owner_only() {
    local mode="${1:-}"
    [[ "${mode}" =~ ^[0-7]+$ ]] || return 0
    (( ( 8#${mode} & 077 ) == 0 ))
}

# ai_tools_owner_only__is_locked <octal-mode> <owner> <operator>: 0 when the mode grants neither group nor other bits
# and <owner>, the name of the account that owns the path, is <operator>, the operator its project resolves to; 1
# otherwise. A path at an owner-only mode that another account owns, the sandbox account among them, is not locked:
# that account reads it. An empty or unparseable mode, and an empty owner or operator, read as not locked, so a reading
# that failed does not report a path locked.
ai_tools_owner_only__is_locked() {
    local mode="${1:-}" owner="${2:-}" operator="${3:-}"
    [[ "${mode}" =~ ^[0-7]+$ && -n "${operator}" && "${owner}" == "${operator}" ]] || return 1
    (( ( 8#${mode} & 077 ) == 0 ))
}

# ai_tools_owner_only__strip_sandbox_residue <fd> <ftype> <group-name> <octal-mode> [operator-group] Strips the residue
# listed in the header from the caller's already-pinned, already-validated inode, so it inherits that caller's TOCTOU
# guarantee. <ftype>/<group-name>/<octal-mode> are the values the caller read from that same descriptor.
#
# Returns 0 when something was stripped, 1 when there was no residue to strip or a removal failed. Sets:
#   AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS   what changed, as an array of acl / setgid / group
#   AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED    what did not change that the strip set out to change, as an array of the same
#                              tokens, `acl` for an ACL that did not read as well: empty for a strip that did every
#                              removal it found residue for, so a walk tells a failed strip from a path without residue
#   AI_TOOLS_OWNER_ONLY__RESIDUE_SURFACE   1 when a third-party group's setgid was left for the caller
#                              to report
#
# AI_TOOLS_RESIDUE_DRY_RUN=1 makes it report without acting: the same arms decide, and each one
# that would fire names itself in AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS, but no setfacl, chmod, or chgrp runs. A preview
# belongs HERE rather than in a caller's own read-only re-implementation, because the question "what is sandbox residue"
# must have exactly one answer -- a second copy of these three arms would eventually promise a strip that no longer
# matches the one performed. The one difference between the modes is what the action list means: what WOULD be attempted
# in a dry run, and what succeeded in a real one.
# shellcheck disable=SC2034  # the three are outputs, read by the walkers and ai-tools-lockdown
ai_tools_owner_only__strip_sandbox_residue() {
    local fd="$1" ftype="$2" grp="$3" mode="$4" opgrp="${5:-}"
    local path="/proc/self/fd/${fd}"
    local changed=1 dry=false
    [[ "${AI_TOOLS_RESIDUE_DRY_RUN:-0}" == 1 ]] && dry=true
    AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS=()
    AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED=()
    AI_TOOLS_OWNER_ONLY__RESIDUE_SURFACE=0

    # Remove only the entries the getfacl read found -- setfacl fails the whole call on an entry that is absent. Each
    # line is compared whole from its start in this shell, so the access entry's text, a suffix of the default's,
    # does not match the default, and no matcher status is read as an answer.
    if command -v getfacl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1; then
        local acl acl_line
        acl="$(getfacl -c -- "${path}" 2>/dev/null)" || { acl=""; AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED+=("acl"); }
        local -a rm=()
        while IFS= read -r acl_line; do
            case "${acl_line}" in
                "group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}:"*)
                    rm+=( -x "group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}" ) ;;
                "default:group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}:"*)
                    rm+=( -x "default:group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}" ) ;;
            esac
        done <<< "${acl}"
        if [[ "${#rm[@]}" -gt 0 ]]; then
            if ${dry} || setfacl -n "${rm[@]}" "${path}" 2>/dev/null; then
                AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS+=("acl")
                changed=0
            else
                AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED+=("acl")
            fi
        fi
    fi

    if [[ "${ftype}" == "directory" && "${mode}" =~ ^[0-7]+$ ]] \
            && (( ( 8#${mode} & 8#2000 ) != 0 )); then
        if [[ "${grp}" == "${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}" ]] \
                || { [[ -n "${opgrp}" ]] && [[ "${grp}" == "${opgrp}" ]]; }; then
            if ${dry} || chmod g-s "${path}" 2>/dev/null; then
                AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS+=("setgid")
                changed=0
            else
                AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED+=("setgid")
            fi
        else
            AI_TOOLS_OWNER_ONLY__RESIDUE_SURFACE=1
        fi
    fi

    # With no operator resolved there is no defensible target, so the group is left as it is rather than guessed at.
    if [[ "${grp}" == "${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}" && -n "${opgrp}" ]] \
            && [[ "${opgrp}" != "${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}" ]]; then
        if ${dry} || chgrp -- "${opgrp}" "${path}" 2>/dev/null; then
            AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS+=("group")
            changed=0
        else
            AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED+=("group")
        fi
    fi

    return "${changed}"
}

# ai_tools_owner_only__lock_fd <fd> <type> <operator> <operator-group> <operator-uid> Lock the inode the caller holds
# on <fd> to the operator alone, through /proc/self/fd/<fd>: owner <operator>:<operator-group>, a regular file 600
# and a directory 700, then the strip of ai_tools_owner_only__strip_sandbox_residue. <fd> is a descriptor
# ai_tools_safe_paths__open_pinned_path pinned, and <type> the type it read from it, so the lock acts on the inode
# the caller checked. Each call's status is read, and the end state is read back from that inode
# (_ai_tools_owner_only__has_lock_permissions): the strip returns 1 both for a path without residue and for a removal
# that failed, so the read-back, and not its status, decides.
#
# Returns 0 locked; 1 when a change failed or the read-back differs from the lock; 2 for a type other than a regular
# file or a directory. AI_TOOLS_OWNER_ONLY__LOCK_MODE holds the mode the lock sets, for the caller's message on either
# status, and the strip's AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS what came off a locked path.
# shellcheck disable=SC2034  # AI_TOOLS_OWNER_ONLY__LOCK_MODE is an output, read by the helpers that lock a path
ai_tools_owner_only__lock_fd() {
    local fd="$1" file_type="$2" operator="$3" operator_group="$4" operator_uid="$5"
    local path="/proc/self/fd/${fd}" observed_mode="" observed_group=""
    AI_TOOLS_OWNER_ONLY__LOCK_MODE="" AI_TOOLS_OWNER_ONLY__RESIDUE_ACTIONS=()
    case "${file_type}" in
        "regular file"|"regular empty file") AI_TOOLS_OWNER_ONLY__LOCK_MODE=600 ;;
        directory)                           AI_TOOLS_OWNER_ONLY__LOCK_MODE=700 ;;
        *)                                   return 2 ;;
    esac
    chown -- "${operator}:${operator_group}" "${path}" 2>/dev/null || return 1
    chmod -- "${AI_TOOLS_OWNER_ONLY__LOCK_MODE}" "${path}" 2>/dev/null || return 1
    # The strip reads the group and the mode the chown and the chmod just made, from the same inode, the group's name
    # on a line of its own. On a directory the numeric chmod leaves the setgid bit standing, which the strip removes.
    { IFS= read -r observed_mode; IFS= read -r observed_group; } \
        < <(stat -L -c $'%a\n%G' -- "${path}" 2>/dev/null) || return 1
    ai_tools_owner_only__strip_sandbox_residue "${fd}" "${file_type}" "${observed_group}" "${observed_mode}" \
        "${operator_group}" || true
    _ai_tools_owner_only__has_lock_permissions "${path}" "${file_type}" "${operator_uid}" "${operator_group}" \
        "${AI_TOOLS_OWNER_ONLY__LOCK_MODE}"
}

# _ai_tools_owner_only__has_lock_permissions <path> <type> <operator-uid> <operator-group> <lock-mode>: 0 when the inode
# at <path> is owned by <operator-uid>, in the group named <operator-group>, at <lock-mode> with neither the setgid
# nor the sticky bit, and its ACL holds neither an access nor a default entry for the sandbox group; 1 otherwise,
# and for a read that fails. A directory's setuid bit is not read: chmod keeps it under a numeric mode, and Linux
# does not act on it.
_ai_tools_owner_only__has_lock_permissions() {
    local path="$1" file_type="$2" operator_uid="$3" operator_group="$4" lock_mode="$5"
    local observed_uid="" observed_mode="" observed_group="" acl="" acl_line mode_bits=8#7777
    { IFS= read -r observed_uid; IFS= read -r observed_mode; IFS= read -r observed_group; } \
        < <(stat -L -c $'%u\n%a\n%G' -- "${path}" 2>/dev/null) || return 1
    [[ "${observed_uid}" == "${operator_uid}" && "${observed_group}" == "${operator_group}" ]] || return 1
    [[ "${observed_mode}" =~ ^[0-7]+$ ]] || return 1
    [[ "${file_type}" != directory ]] || mode_bits=8#3777
    (( (8#${observed_mode} & mode_bits) == 8#${lock_mode} )) || return 1
    acl="$(getfacl -c -- "${path}" 2>/dev/null)" || return 1
    [[ -n "${acl}" ]] || return 1
    while IFS= read -r acl_line; do
        case "${acl_line}" in
            "group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}:"*|"default:group:${AI_TOOLS_OWNER_ONLY__SANDBOX_GROUP}:"*)
                return 1 ;;
        esac
    done <<< "${acl}"
}
