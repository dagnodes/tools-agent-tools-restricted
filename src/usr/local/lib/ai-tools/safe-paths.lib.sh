#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/safe-paths.lib.sh
# Single source of truth for the system directories the ai-tools elevated helpers refuse to operate on, plus the guard
# that enforces it, the check that holds a pinned descriptor to the path a helper authorized, and the pin built on it.
# Defense in depth against an operator config error: the project registry alone would let a recursive
# chown/setgid/setfacl/relabel run wherever it points, so a system directory mistakenly added to it (or passed
# to a helper) could be rewritten. This list is the independent backstop -- the launch wrapper, the claim CLI, and every
# elevated helper refuse a protected target regardless of the registry, before acting. Each function states the rule it
# applies; which consumers call which, and what a failed load does, are in safe-paths.rule.md.
#
# Sourced (not executed) so every consumer shares ONE list and ONE matcher. Deployed 644 root:root (world-readable,
# and it does not carry any secrets; the operator wrapper, the CLI, and the root helpers all read it) like msg.lib.sh /
# log.lib.sh.

# shellcheck disable=SC2034  # consumed by the sourcing scripts and the test suite
AI_TOOLS_SAFE_PATHS__PROTECTED_PATHS=(
    /                                              # the filesystem root itself
    /bin /sbin /lib /lib64 /lib32 /libx32          # usrmerge compat symlinks + libraries
    /usr /usr/bin /usr/sbin /usr/lib /usr/lib64 /usr/libexec /usr/local
    /etc                                           # system configuration
    /var /var/tmp                                  # variable/runtime state, spool, logs, DBs
    /boot /boot/efi /efi                           # bootloader, kernels, EFI system partition
    /root                                          # the root account's home
    /home                                          # parent of every user home (homes themselves pass)
    /srv                                           # served data
    /opt /opt/ai-tools                             # add-on packages + the sandbox control plane
    /dev /proc /sys /run                           # device, kernel, and runtime pseudo-filesystems
    /mnt /media                                    # mount points
    /tmp /lost+found                               # scratch space + fsck recovery
)

# ai_tools_safe_paths__match_protected_path <abspath> Print the matching protected entry and return 0 when <abspath> is
# protected -- it equals an entry, is an ancestor that contains one, or is a user home root. Return 1 otherwise. Expects
# an absolute path; normalizes a trailing slash so "/etc/" matches "/etc" and bare root stays "/".
ai_tools_safe_paths__match_protected_path() {
    local path="${1:-}" entry
    [[ -n "${path}" ]] || return 1
    path="${path%/}"; [[ -z "${path}" ]] && path="/"
    for entry in "${AI_TOOLS_SAFE_PATHS__PROTECTED_PATHS[@]}"; do
        [[ "${path}" == "${entry}" ]] && { printf '%s\n' "${entry}"; return 0; }   # exact
        [[ "${entry}" == "${path}/"* ]] && { printf '%s\n' "${entry}"; return 0; } # path contains entry
    done
    # User home roots: a direct child of /home matches exactly; deeper paths pass.
    if [[ "${path}" =~ ^/home/[^/]+$ ]]; then
        printf '%s\n' "${path} (user home root)"; return 0
    fi
    return 1
}

# ai_tools_safe_paths__is_traverse_grant_allowed <path> <owner_user> Return 0 when a TRAVERSE-ONLY ACL
# (u:SANDBOX_USER:--x) may be granted on <path>: it is a directory <owner_user> owns, and it either does not match any
# protected path or matches ONLY as <owner_user>'s own home root. Return 1 for every system directory, for /home itself,
# and for any other user's home root.
#
# This is a SECOND, NARROWER predicate beside the target backstop, not a relaxation of it.
# ai_tools_safe_paths__match_protected_path still refuses a home root as the TARGET of a claim, an unclaim, a lockdown
# or any elevated walk, and this predicate leaves that unchanged. What differs is the operation being vetted: a claim
# rewrites group, mode and ACLs across a whole tree, while this grants one `--x` entry on one directory -- search
# permission on that directory alone, which permits traversal and neither a listing of it nor any access to the files
# inside, whose own modes and ACLs still decide. Refusing an operator's own home root for THAT is what made every
# project at /home/<user>/<proj> permanently unreachable, with a sandbox clone the only way in.
#
# The owner check is what keeps the home-root carve-out honest: it allows the home of the operator the run acts
# for, and no one else's.
ai_tools_safe_paths__is_traverse_grant_allowed() {
    local path="${1:-}" owner_user="${2:-}" matched
    [[ -n "${path}" && -n "${owner_user}" ]] || return 1
    [[ -d "${path}" ]] || return 1
    path="${path%/}"; [[ -z "${path}" ]] && path="/"
    [[ "$(stat -c '%U' "${path}" 2>/dev/null || true)" == "${owner_user}" ]] || return 1
    matched="$(ai_tools_safe_paths__match_protected_path "${path}")" || return 0
    # The sole permitted match: <owner_user>'s own home root, which the matcher reports with the "(user home root)"
    # suffix. Compared against the account's real home so a path that merely looks like /home/<name> is not accepted
    # on its shape.
    [[ "${matched}" == *"(user home root)" ]] || return 1
    local home; home="$(getent passwd "${owner_user}" 2>/dev/null | cut -d: -f6)"
    [[ -n "${home}" ]] || return 1
    home="$(realpath -m -- "${home}" 2>/dev/null || printf '%s' "${home}")"
    [[ "${path}" == "${home%/}" ]]
}

# ai_tools_safe_paths__assert_safe_target <path> [operation-label] When <path> resolves to a protected system directory,
# emit a framed refusal (a msg.lib box on a terminal, plain lines otherwise), log it at WARNING, and return 1
# so the caller aborts BEFORE acting. Return 0 silently when the path is safe. The path is resolved with `realpath -m`
# (no existence requirement) and falls back to the raw argument, so an unresolvable path is still matched
# against the list rather than slipping through.
ai_tools_safe_paths__assert_safe_target() {
    local raw_path="${1:-}" operation="${2:-operation}" resolved_path matched_entry
    resolved_path="$(realpath -m -- "${raw_path}" 2>/dev/null)" || resolved_path="${raw_path}"
    matched_entry="$(ai_tools_safe_paths__match_protected_path "${resolved_path}")" || return 0
    local line_detail="It is on the ai-tools protected-paths backstop (matched ${matched_entry}); the sandbox does not operate on system directories. A real project must live elsewhere -- do not add a system directory to your project registry."
    # One code for every consumer: the refusal is the backstop's, whichever helper reached it.
    ai_tools_msg__error MSG-Q6H3 "Refusing the ${operation}: the target is a protected system directory." \
        "${resolved_path}" "${line_detail}"
    declare -F ai_tools_log__warn >/dev/null 2>&1 \
        && ai_tools_log__warn "refused ${operation} on protected path ${resolved_path} (matched ${matched_entry})"
    return 1
}

# ai_tools_safe_paths__is_path_absent <path> Return 0 when an lstat(2) of <path> fails with ENOENT or ENOTDIR, no
# entry at <path>, and 1 when it reads an entry or fails for any other reason (EACCES, an I/O error, no stat(1)).
# A walk that could not pin a path it listed reads it here: a path gone since the listing is a confirmed absence, which
# the walk does not count as a write that failed, and every other reading is one. LC_ALL=C pins the two error texts
# it matches, the ones ai_tools_records_base__read_subject_type matches.
ai_tools_safe_paths__is_path_absent() {
    local described
    described="$(LC_ALL=C stat -c %i -- "${1:-}" 2>&1)" && return 1
    case "${described}" in
        *': No such file or directory'|*': Not a directory') return 0 ;;
    esac
    return 1
}

# ai_tools_safe_paths__is_pinned_fd_at_path <fd> <path> Return 0 when the kernel names the inode <fd> holds open
# at exactly <path>, read with readlink over /proc/self/fd; return 1 otherwise, and for a closed descriptor or an empty
# argument.
#
# The pre-open identity read through the path and the post-open read from the descriptor catch a leaf swapped
# for a symlink -- a link has an inode of its own -- and not an ancestor swapped for one before the first read: both
# lookups then follow the link to one inode outside the project, and agree. <path> is a real path the caller authorized
# before the open (a walk's root is canonical and find does not follow symlinks; ai-tools-chown resolves its argument
# with realpath), so the kernel's own name for the pinned inode equals it only while every component is the directory
# the caller enumerated. A rename since the open and an unlink (a "(deleted)" suffix) mismatch as well, each a refusal
# the next walk repairs. The sandbox account cannot bind-mount (RestrictNamespaces, no privilege), so it cannot make
# the kernel name one inode by another path. Which helpers call it, and where in the apply sequence: safe-paths.rule.md.
ai_tools_safe_paths__is_pinned_fd_at_path() {
    local fd="${1:-}" expected_path="${2:-}" descriptor_path
    [[ -n "${fd}" && -n "${expected_path}" ]] || return 1
    descriptor_path="$(readlink -- "/proc/self/fd/${fd}" 2>/dev/null)" || return 1
    [[ "${descriptor_path}" == "${expected_path}" ]]
}

# ai_tools_safe_paths__open_pinned_path <path> [<identity>] Open <path> read-only and hold the inode it names,
# for a root change made through /proc/self/fd/<fd>. The path's identity, link count and type are read without following
# a link, and anything but a regular file or a directory is refused before the open, since the open would follow
# a symbolic link and block on a FIFO. Identity, owner, group, mode, link count and type are then read
# from the descriptor, and the pin holds when the two reads name one inode of one type, a regular file carries one link
# count at both, and ai_tools_safe_paths__is_pinned_fd_at_path holds. An <identity> recorded earlier
# (`<device>:<inode>`, as `stat -c %d:%i` prints it) must equal the path's identity at the open as well, so a caller
# that listed a path applies to the inode it listed. <path> is the real path the caller authorized.
#
# Returns 0 with the descriptor open in AI_TOOLS_SAFE_PATHS__PINNED_FD, which the caller closes, and the fields read
# from it in AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY, _UID, _GROUP_ID, _GROUP (the group's name, read on a line of its own,
# since a directory service may give it a space), _MODE (octal), _LINK_COUNT and _TYPE (`stat`'s %F: `regular file`,
# `regular empty file` or `directory`). Returns 2 for a path of another type and 1 for every other refusal: a path
# whose read or open fails, an identity other than <identity>, two reads that disagree, or a kernel name other than
# <path>. No descriptor is left open on a non-zero status, and the fields are empty.
# shellcheck disable=SC2034  # the fields are outputs, read by the helpers that change a pinned inode
ai_tools_safe_paths__open_pinned_path() {
    local path="${1:-}" expected_identity="${2:-}" path_identity path_link_count path_type descriptor_fields
    local descriptor_identity descriptor_uid descriptor_group_id descriptor_mode descriptor_link_count descriptor_type
    local descriptor_group
    AI_TOOLS_SAFE_PATHS__PINNED_FD="" AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY="" AI_TOOLS_SAFE_PATHS__PINNED_UID=""
    AI_TOOLS_SAFE_PATHS__PINNED_GROUP_ID="" AI_TOOLS_SAFE_PATHS__PINNED_GROUP="" AI_TOOLS_SAFE_PATHS__PINNED_MODE=""
    AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT="" AI_TOOLS_SAFE_PATHS__PINNED_TYPE=""
    [[ -n "${path}" ]] || return 1
    # %F is several words, so it is the last field.
    IFS=' ' read -r path_identity path_link_count path_type \
        < <(LC_ALL=C stat -c '%d:%i %h %F' -- "${path}" 2>/dev/null) || return 1
    [[ -z "${expected_identity}" || "${path_identity}" == "${expected_identity}" ]] || return 1
    case "${path_type}" in
        "regular file"|"regular empty file"|directory) ;;
        *) return 2 ;;
    esac
    # The brace group scopes the 2>/dev/null to the open; a bare `exec {fd}< file 2>/dev/null` keeps stderr closed
    # for the rest of the caller's shell (shellcheck.rule.md).
    { exec {AI_TOOLS_SAFE_PATHS__PINNED_FD}< "${path}"; } 2>/dev/null || { AI_TOOLS_SAFE_PATHS__PINNED_FD=""; return 1; }
    # The numeric fields and the type on the first line, %F last since it is several words; the group's name alone
    # on the second.
    descriptor_fields="$(LC_ALL=C stat -L -c $'%d:%i %u %g %a %h %F\n%G' \
        "/proc/self/fd/${AI_TOOLS_SAFE_PATHS__PINNED_FD}" 2>/dev/null)" || descriptor_fields=""
    { IFS=' ' read -r descriptor_identity descriptor_uid descriptor_group_id descriptor_mode descriptor_link_count \
        descriptor_type; IFS= read -r descriptor_group; } <<< "${descriptor_fields}" || true
    if [[ -z "${descriptor_fields}" || -z "${descriptor_group}" || "${descriptor_identity}" != "${path_identity}" ]] \
            || [[ "${descriptor_type%% *}" != "${path_type%% *}" ]] \
            || [[ "${descriptor_type}" != directory && "${descriptor_link_count}" != "${path_link_count}" ]] \
            || ! ai_tools_safe_paths__is_pinned_fd_at_path "${AI_TOOLS_SAFE_PATHS__PINNED_FD}" "${path}"; then
        exec {AI_TOOLS_SAFE_PATHS__PINNED_FD}<&-
        AI_TOOLS_SAFE_PATHS__PINNED_FD=""
        return 1
    fi
    AI_TOOLS_SAFE_PATHS__PINNED_IDENTITY="${descriptor_identity}" AI_TOOLS_SAFE_PATHS__PINNED_UID="${descriptor_uid}"
    AI_TOOLS_SAFE_PATHS__PINNED_GROUP_ID="${descriptor_group_id}" AI_TOOLS_SAFE_PATHS__PINNED_GROUP="${descriptor_group}"
    AI_TOOLS_SAFE_PATHS__PINNED_MODE="${descriptor_mode}" AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT="${descriptor_link_count}"
    AI_TOOLS_SAFE_PATHS__PINNED_TYPE="${descriptor_type}"
}

# _ai_tools_safe_paths__get_error_reason <stderr> : print the text after the last `: ` of a coreutils error line read
# in the C locale, the errno text, which follows the name, so a name carrying the same words does not decide it; print
# nothing for a line of any other shape.
_ai_tools_safe_paths__get_error_reason() {
    local error_text="${1%$'\n'}"
    [[ "${error_text}" == *": "* ]] || return 0
    printf '%s' "${error_text##*: }"
}

# _ai_tools_safe_paths__walk_operator_config_path <written-path> <entries-variable> <destination-variable> : walk
# <written-path> from / as path resolution does, following each link, and set <entries-variable> to the canonical
# location of every entry the walk meets -- each component of the path and of each link target it follows, held at its
# own location without following its own link -- and <destination-variable> to where the walk ends. Return 0. Each entry
# is read with `readlink`, whose C-locale error tells a component that exists and is not a link (`Invalid argument`)
# and one that is absent (`No such file or directory`) without a getattr on it, so the walk makes the reading
# the handback domain's search permission allows; past an absent component the rest is taken as written. A non-root
# caller takes the rest as written past `Permission denied` too, so a home it lacks search on reads as written; for root
# that reading returns 1, as every other one does for any caller -- a component under a non-directory, more than 40
# links, and a `readlink` that did not run, which bash reports with exit 126 or 127 where `readlink` exits 1, since
# a blocked executable's text also ends in `Permission denied`. The locals carry the function's prefix, since the two
# variables name the caller's through namerefs.
_ai_tools_safe_paths__walk_operator_config_path() {
    local -n _ai_tools_safe_paths__walk_entries="$2" _ai_tools_safe_paths__walk_destination="$3"
    local _ai_tools_safe_paths__walk_current=/ _ai_tools_safe_paths__walk_component _ai_tools_safe_paths__walk_entry
    local _ai_tools_safe_paths__walk_output _ai_tools_safe_paths__walk_target _ai_tools_safe_paths__walk_as_written=false
    local -i _ai_tools_safe_paths__walk_links=0 _ai_tools_safe_paths__walk_status
    local -a _ai_tools_safe_paths__walk_pending=() _ai_tools_safe_paths__walk_parts=()
    _ai_tools_safe_paths__walk_entries=()
    _ai_tools_safe_paths__walk_destination=""
    mapfile -d / -t _ai_tools_safe_paths__walk_pending < <(printf '%s' "$1")
    while (( ${#_ai_tools_safe_paths__walk_pending[@]} )); do
        _ai_tools_safe_paths__walk_component="${_ai_tools_safe_paths__walk_pending[0]}"
        _ai_tools_safe_paths__walk_pending=("${_ai_tools_safe_paths__walk_pending[@]:1}")
        case "${_ai_tools_safe_paths__walk_component}" in
            ''|.) continue ;;
            ..)   _ai_tools_safe_paths__walk_current="${_ai_tools_safe_paths__walk_current%/*}"
                  [[ -n "${_ai_tools_safe_paths__walk_current}" ]] || _ai_tools_safe_paths__walk_current=/
                  continue ;;
        esac
        _ai_tools_safe_paths__walk_entry="${_ai_tools_safe_paths__walk_current%/}/${_ai_tools_safe_paths__walk_component}"
        _ai_tools_safe_paths__walk_entries+=("${_ai_tools_safe_paths__walk_entry}")
        if ${_ai_tools_safe_paths__walk_as_written}; then
            _ai_tools_safe_paths__walk_current="${_ai_tools_safe_paths__walk_entry}"
            continue
        fi
        _ai_tools_safe_paths__walk_status=0
        _ai_tools_safe_paths__walk_output="$(LC_ALL=C readlink -v -- "${_ai_tools_safe_paths__walk_entry}" 2>&1 \
            && printf x)" || _ai_tools_safe_paths__walk_status=$?
        if (( _ai_tools_safe_paths__walk_status == 0 )); then
            (( ++_ai_tools_safe_paths__walk_links <= 40 )) || return 1
            _ai_tools_safe_paths__walk_target="${_ai_tools_safe_paths__walk_output%x}"
            _ai_tools_safe_paths__walk_target="${_ai_tools_safe_paths__walk_target%$'\n'}"
            mapfile -d / -t _ai_tools_safe_paths__walk_parts < <(printf '%s' "${_ai_tools_safe_paths__walk_target}")
            _ai_tools_safe_paths__walk_pending=(
                "${_ai_tools_safe_paths__walk_parts[@]+"${_ai_tools_safe_paths__walk_parts[@]}"}"
                "${_ai_tools_safe_paths__walk_pending[@]+"${_ai_tools_safe_paths__walk_pending[@]}"}")
            [[ "${_ai_tools_safe_paths__walk_target}" != /* ]] || _ai_tools_safe_paths__walk_current=/
            continue
        fi
        (( _ai_tools_safe_paths__walk_status == 1 )) || return 1
        case "$(_ai_tools_safe_paths__get_error_reason "${_ai_tools_safe_paths__walk_output}")" in
            "Invalid argument") ;;
            "No such file or directory") _ai_tools_safe_paths__walk_as_written=true ;;
            "Permission denied") (( EUID != 0 )) || return 1
                                 _ai_tools_safe_paths__walk_as_written=true ;;
            *) return 1 ;;
        esac
        _ai_tools_safe_paths__walk_current="${_ai_tools_safe_paths__walk_entry}"
    done
    _ai_tools_safe_paths__walk_destination="${_ai_tools_safe_paths__walk_current}"
}

# _ai_tools_safe_paths__sanitize_for_display <text> : print <text> through log.lib.sh's allowlist sanitizer where it is
# loaded, and with every byte outside printable ASCII removed where it is not, since a path a session names reaches
# a terminal and the journal here.
_ai_tools_safe_paths__sanitize_for_display() {
    if declare -F ai_tools_log__sanitize >/dev/null 2>&1; then
        ai_tools_log__sanitize "$1"
    else
        printf '%s' "$1" | LC_ALL=C tr -cd '[:print:]'
    fi
}

# ai_tools_safe_paths__find_operator_config_overlap <path> [<operator>...] : decide whether the canonical <path>
# overlaps an operator's ~/.config/ai-tools -- equals it, sits in it, or holds it, or is or holds an entry the walk
# to it meets, every link on the way and in a link's target included, at that entry's own location -- over the operators
# OPERATORS names in operator.conf and each <operator> given. That directory holds the project registry and the secret
# patterns the root helpers read as trusted input. Prints one TAB-separated record, each field through the display
# sanitizer, so the record is one line however the paths are spelled, and returns:
#   0  `overlap <operator> <directory>`
#   1  no record: no operator's directory overlaps <path>
#   2  `unknown list <file>`: OPERATORS did not read as a list -- the file not read whole, a value the reader marks
#      invalid (ai_tools_conf__list_invalid), or conf.lib.sh not loaded; an absent key is an empty list
#   2  `unknown lookup <operator>`: the account database lookup failed for a reason other than an absent name, or gave
#      a home that is not an absolute path
#   2  `unknown resolve <operator> <directory-as-written>`: the walk to the directory did not complete
#      (_ai_tools_safe_paths__walk_operator_config_path), which for root is any reading but a complete one
# A name the account database does not hold (getent exit 2) has no directory and is passed over. How far the walk reads
# is the caller's own, read where the path is resolved: root follows every link its domain may read and refuses
# where a link it meets does not read, as in the handback domain under its policy, and any other caller reads a home it
# cannot enter as written, so a link inside it is not followed there.
ai_tools_safe_paths__find_operator_config_overlap() {
    local project_path="${1:-}" operator_name passwd_entry operator_list_status=0 account_lookup_status
    local operator_home config_directory entry_location
    local -a config_entries=()
    local operator_config_file="${AI_TOOLS_OPERATOR_CONF:-/etc/ai-tools/operator.conf}"
    local -a operators=()
    shift
    if ! declare -F ai_tools_conf__read_list >/dev/null 2>&1; then
        _ai_tools_safe_paths__print_record unknown list "${operator_config_file}"
        return 2
    fi
    ai_tools_conf__read_list operators "${operator_config_file}" OPERATORS 2>/dev/null || operator_list_status=$?
    if (( operator_list_status > 1 || (operator_list_status == 0 && ${ai_tools_conf__list_invalid:-0}) )); then
        _ai_tools_safe_paths__print_record unknown list "${operator_config_file}"
        return 2
    fi
    for operator_name in "${operators[@]+"${operators[@]}"}" "$@"; do
        [[ -n "${operator_name}" ]] || continue
        account_lookup_status=0
        passwd_entry="$(getent passwd "${operator_name}" 2>/dev/null)" || account_lookup_status=$?
        (( account_lookup_status != 2 )) || continue
        operator_home=""
        (( account_lookup_status != 0 )) || operator_home="$(cut -d: -f6 <<< "${passwd_entry}")"
        if [[ "${operator_home}" != /* ]]; then
            _ai_tools_safe_paths__print_record unknown lookup "${operator_name}"
            return 2
        fi
        if ! _ai_tools_safe_paths__walk_operator_config_path "${operator_home%/}/.config/ai-tools" config_entries \
                config_directory; then
            _ai_tools_safe_paths__print_record unknown resolve "${operator_name}" "${operator_home%/}/.config/ai-tools"
            return 2
        fi
        if [[ "${project_path}" == "${config_directory}" || "${project_path}" == "${config_directory}/"* \
                || "${config_directory}" == "${project_path%/}/"* ]]; then
            _ai_tools_safe_paths__print_record overlap "${operator_name}" "${config_directory}"
            return 0
        fi
        # Root reads the registry and the patterns through the written path, so each entry the walk met is held too,
        # at its own location: a project that is such an entry or holds it could replace it, a link among them.
        for entry_location in "${config_entries[@]+"${config_entries[@]}"}"; do
            if [[ "${project_path}" == "${entry_location}" || "${entry_location}" == "${project_path%/}/"* ]]; then
                _ai_tools_safe_paths__print_record overlap "${operator_name}" "${entry_location}"
                return 0
            fi
        done
    done
    return 1
}

# _ai_tools_safe_paths__print_record <field>... : print the fields as one TAB-separated line, each through the display
# sanitizer.
_ai_tools_safe_paths__print_record() {
    local field record=""
    for field in "$@"; do record+="${record:+$'\t'}$(_ai_tools_safe_paths__sanitize_for_display "${field}")"; done
    printf '%s\n' "${record}"
}

# ai_tools_safe_paths__report_operator_config_refusal <record> <operation> <path> : print the refusal
# ai_tools_safe_paths__find_operator_config_overlap's <record> selects for <operation> on <path> to stderr, in plain
# mode's shape -- the code on a line of its own, then the message -- and log it at WARNING. The overlap and the two
# readings an invoker can make are the claim CLI's codes, cited here; the reading root alone makes is this library's.
ai_tools_safe_paths__report_operator_config_refusal() {
    local overlap_record="${1:-}" operation="${2:-operation}" path result_kind operator_name result_detail config_path
    path="$(_ai_tools_safe_paths__sanitize_for_display "${3:-}")"
    IFS=$'\t' read -r result_kind result_detail _ <<< "${overlap_record}"
    case "${result_kind}:${result_detail}" in
        overlap:*)
            IFS=$'\t' read -r _ operator_name config_path <<< "${overlap_record}"
            printf 'MSG-U4F6\n%s\n%s\n' "Refusing the ${operation}: ${path} overlaps ${operator_name}'s ai-tools configuration ${config_path}, which holds that operator's project registry and secret patterns." \
                "A registry line a claim wrote for it stays; atr projects unclaim removes it." >&2 ;;
        unknown:list)
            IFS=$'\t' read -r _ _ config_path <<< "${overlap_record}"
            printf 'MSG-E2N5\n%s\n' "Refusing the ${operation}: OPERATORS in ${config_path} did not read as a list, so ${path} cannot be checked against every operator's ai-tools configuration." >&2 ;;
        unknown:lookup)
            IFS=$'\t' read -r _ _ operator_name <<< "${overlap_record}"
            printf 'MSG-M2F2\n%s\n' "Refusing the ${operation}: the account database does not give ${operator_name}'s home, so ${path} cannot be checked against that operator's ai-tools configuration." >&2 ;;
        *)
            IFS=$'\t' read -r _ _ operator_name config_path <<< "${overlap_record}"
            _ai_tools_safe_paths__print_refusal MSG-W9D7 "Refusing the ${operation}: ${config_path} did not resolve, so ${path} cannot be checked against ${operator_name}'s ai-tools configuration; readlink each component of it to find the one that does not read." ;;
    esac
    declare -F ai_tools_log__warn >/dev/null 2>&1 \
        && ai_tools_log__warn "refused ${operation} on ${path}: ${overlap_record//$'\t'/ }"
    return 0
}

# _ai_tools_safe_paths__print_refusal <code> <message> : print <code> and <message> to stderr, each on a line of its
# own.
_ai_tools_safe_paths__print_refusal() { printf '%s\n%s\n' "$1" "$2" >&2; }

# ai_tools_safe_paths__assert_outside_operator_config <path> <operation> [<operator>...] : return 0
# when ai_tools_safe_paths__find_operator_config_overlap does not find an operator's ~/.config/ai-tools overlapping
# the canonical <path>; otherwise print the refusal its record selects and return 1, so the caller refuses before it
# writes. An overlap and a reading that is not known refuse alike.
ai_tools_safe_paths__assert_outside_operator_config() {
    local path="${1:-}" operation="${2:-operation}" overlap_record overlap_status=0
    shift 2
    overlap_record="$(ai_tools_safe_paths__find_operator_config_overlap "${path}" "$@")" || overlap_status=$?
    (( overlap_status != 1 )) || return 0
    ai_tools_safe_paths__report_operator_config_refusal "${overlap_record}" "${operation}" "${path}"
    return 1
}

# msg.lib is REQUIRED (the refusal renders through it, and the sourcing helpers rely on its ai_tools_msg__confirm):
# a bare source, so a missing lib fails this library's own load and the consumer's fail-closed handling takes over.
# msg.lib carries an include guard, so a consumer that already sourced it re-sources a no-op. The sibling path loads
# the msg.lib.sh beside this file, so a checkout's installer reads the checkout's copy on a host with no installed one.
# shellcheck source=SCRIPTDIR/msg.lib.sh
source "${BASH_SOURCE[0]%/*}/msg.lib.sh"
