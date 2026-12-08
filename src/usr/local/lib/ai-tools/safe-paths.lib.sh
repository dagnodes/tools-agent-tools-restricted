#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/safe-paths.lib.sh
# Single source of truth for the system directories the ai-tools elevated helpers refuse to operate on, plus the guard
# that enforces it, and the check that holds a pinned descriptor to the path a helper authorized. Defense in depth
# against an operator config error: the project registry alone would let a recursive chown/setgid/setfacl/relabel run
# wherever it points, so a system directory mistakenly added to it (or passed to a helper) could be rewritten. This list
# is the independent backstop -- the launch wrapper, the claim CLI, and every elevated helper refuse a protected target
# regardless of the registry, before acting. Each function states the rule it applies; which consumers call
# which, and what a failed load does, are in safe-paths.rule.md.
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

# _ai_tools_safe_paths__resolve_config_directory <written-path> : print the canonical form of an operator's
# ~/.config/ai-tools, given as written. `realpath -e` decides where the directory exists. Where it does not, a caller
# other than root prints the `realpath -m` form, which reads a home it cannot enter as written; root prints it only
# where `stat` reports each component from the end back to the deepest existing one absent, and that one a directory,
# and returns 1 for every other reading: a component that exists and does not resolve, or whose existence `stat` could
# not read, as under a denial that `realpath -m` reads past.
_ai_tools_safe_paths__resolve_config_directory() {
    local written_path="$1" resolved_path existing_path stat_output LC_ALL=C
    if resolved_path="$(realpath -e -- "${written_path}" 2>/dev/null)"; then
        printf '%s\n' "${resolved_path}"
        return 0
    fi
    resolved_path="$(realpath -m -- "${written_path}" 2>/dev/null)" || return 1
    if (( EUID != 0 )); then
        printf '%s\n' "${resolved_path}"
        return 0
    fi
    existing_path="${resolved_path}"
    until stat_output="$(stat -c '%F' -- "${existing_path}" 2>&1)"; do
        [[ "${stat_output}" == *"No such file or directory"* ]] || return 1
        existing_path="${existing_path%/*}"
        [[ -n "${existing_path}" ]] || existing_path=/
    done
    [[ "${stat_output}" == directory && "${existing_path}" != "${resolved_path}" ]] || return 1
    printf '%s\n' "${resolved_path}"
}

# ai_tools_safe_paths__find_operator_config_overlap <path> [<operator>...] : decide whether the canonical <path>
# overlaps an operator's ~/.config/ai-tools -- equals it, sits in it, or holds it -- over the operators OPERATORS names
# in operator.conf and each <operator> given. That directory holds the project registry and the secret patterns the root
# helpers read as trusted input. Prints one TAB-separated record and returns:
#   0  `overlap <operator> <directory>`
#   1  no record: no operator's directory overlaps <path>
#   2  `unknown list <file>`: OPERATORS did not read as a list -- the file not read whole, a value the reader marks
#      invalid (ai_tools_conf__list_invalid), or conf.lib.sh not loaded; an absent key is an empty list
#   2  `unknown lookup <operator>`: the account database lookup failed for a reason other than an absent name, or gave
#      a home that is not an absolute path
#   2  `unknown resolve <operator> <directory-as-written>`: the directory did not resolve
#      (_ai_tools_safe_paths__resolve_config_directory), which for root is any reading but a completed one
# A name the account database does not hold (getent exit 2) has no directory and is passed over. The capability
# that decides how far a home reads is the caller's own, read where the path is resolved: root follows every link,
# and any other caller reads a home it cannot enter as written, so a link inside it is not followed there.
ai_tools_safe_paths__find_operator_config_overlap() {
    local project_path="${1:-}" operator_name passwd_entry lookup_status=0 operator_home config_directory
    local operator_config_file="${AI_TOOLS_OPERATOR_CONF:-/etc/ai-tools/operator.conf}"
    local -a operators=()
    shift
    if ! declare -F ai_tools_conf__read_list >/dev/null 2>&1; then
        printf 'unknown\tlist\t%s\n' "${operator_config_file}"
        return 2
    fi
    ai_tools_conf__read_list operators "${operator_config_file}" OPERATORS 2>/dev/null || lookup_status=$?
    if (( lookup_status > 1 || (lookup_status == 0 && ${ai_tools_conf__list_invalid:-0}) )); then
        printf 'unknown\tlist\t%s\n' "${operator_config_file}"
        return 2
    fi
    for operator_name in "${operators[@]+"${operators[@]}"}" "$@"; do
        [[ -n "${operator_name}" ]] || continue
        lookup_status=0
        passwd_entry="$(getent passwd "${operator_name}" 2>/dev/null)" || lookup_status=$?
        (( lookup_status != 2 )) || continue
        operator_home=""
        (( lookup_status != 0 )) || operator_home="$(cut -d: -f6 <<< "${passwd_entry}")"
        if [[ "${operator_home}" != /* ]]; then
            printf 'unknown\tlookup\t%s\n' "${operator_name}"
            return 2
        fi
        if ! config_directory="$(_ai_tools_safe_paths__resolve_config_directory "${operator_home}/.config/ai-tools")"; then
            printf 'unknown\tresolve\t%s\t%s\n' "${operator_name}" "${operator_home}/.config/ai-tools"
            return 2
        fi
        if [[ "${project_path}" == "${config_directory}" || "${project_path}" == "${config_directory}/"* \
                || "${config_directory}" == "${project_path%/}/"* ]]; then
            printf 'overlap\t%s\t%s\n' "${operator_name}" "${config_directory}"
            return 0
        fi
    done
    return 1
}

# _ai_tools_safe_paths__get_printable <text> : print <text> through log.lib.sh's allowlist sanitizer where it is loaded,
# and with every byte outside printable ASCII removed where it is not, since a path a session names reaches a terminal
# and the journal here.
_ai_tools_safe_paths__get_printable() {
    if declare -F ai_tools_log__sanitize >/dev/null 2>&1; then
        ai_tools_log__sanitize "$1"
    else
        printf '%s' "$1" | LC_ALL=C tr -cd '[:print:]'
    fi
}

# ai_tools_safe_paths__report_operator_config_refusal <record> <operation> <path> : print the refusal
# ai_tools_safe_paths__find_operator_config_overlap's <record> selects for <operation> on <path> to stderr, in plain
# mode's shape -- the code on a line of its own, then the message -- and log it at WARNING. The overlap and the two
# readings an invoker can make are the claim CLI's codes, cited here; the reading root alone makes is this library's.
ai_tools_safe_paths__report_operator_config_refusal() {
    local record="${1:-}" operation="${2:-operation}" path kind first_field second_field third_field IFS=$'\t'
    path="$(_ai_tools_safe_paths__get_printable "${3:-}")"
    read -r kind first_field second_field third_field <<< "${record}"
    first_field="$(_ai_tools_safe_paths__get_printable "${first_field}")"
    second_field="$(_ai_tools_safe_paths__get_printable "${second_field}")"
    third_field="$(_ai_tools_safe_paths__get_printable "${third_field}")"
    case "${kind}:${first_field}" in
        overlap:*)
            printf 'MSG-U4F6\n%s\n%s\n' "Refusing the ${operation}: ${path} overlaps ${first_field}'s ai-tools configuration ${second_field}, which holds that operator's project registry and secret patterns." \
                "A registry line a claim wrote for it stays; atr projects unclaim removes it." >&2 ;;
        unknown:list)
            printf 'MSG-E2N5\n%s\n' "Refusing the ${operation}: OPERATORS in ${second_field} did not read as a list, so ${path} cannot be checked against every operator's ai-tools configuration." >&2 ;;
        unknown:lookup)
            printf 'MSG-M2F2\n%s\n' "Refusing the ${operation}: the account database does not give ${second_field}'s home, so ${path} cannot be checked against that operator's ai-tools configuration." >&2 ;;
        *)
            _ai_tools_safe_paths__print_refusal MSG-W9D7 "Refusing the ${operation}: ${third_field} did not resolve, so ${path} cannot be checked against ${second_field}'s ai-tools configuration; stat each component of it as root to find the one that does not read." ;;
    esac
    declare -F ai_tools_log__warn >/dev/null 2>&1 \
        && ai_tools_log__warn "refused ${operation} on ${path}: ${record//$'\t'/ }"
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
    local path="${1:-}" operation="${2:-operation}" record overlap_status=0
    shift 2
    record="$(ai_tools_safe_paths__find_operator_config_overlap "${path}" "$@")" || overlap_status=$?
    (( overlap_status != 1 )) || return 0
    ai_tools_safe_paths__report_operator_config_refusal "${record}" "${operation}" "${path}"
    return 1
}

# msg.lib is REQUIRED (the refusal renders through it, and the sourcing helpers rely on its ai_tools_msg__confirm):
# a bare source, so a missing lib fails this library's own load and the consumer's fail-closed handling takes over.
# msg.lib carries an include guard, so a consumer that already sourced it re-sources a no-op. The sibling path loads
# the msg.lib.sh beside this file, so a checkout's installer reads the checkout's copy on a host with no installed one.
# shellcheck source=SCRIPTDIR/msg.lib.sh
source "${BASH_SOURCE[0]%/*}/msg.lib.sh"
