#!/usr/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/libexec/ai-tools/ai-tools-secrets
# Locks named paths of a claimed project to the operator alone, or opens named locked paths to the agent: the root half
# of `atr projects secrets lock` and `atr projects secrets unlock`, one helper for the two directions of one operation.
# It changes exactly the paths it is given and does not walk a directory: a directory locked takes its subtree
# out of the agent's reach by its mode, and a directory opened leaves each path inside it at the mode it has.
#
# Every path is checked before any path changes, and one refusal refuses the run: each path must be its own real path,
# pass the protected-paths backstop, lie in one claimed, enabled project of one operator outside every registry '!'
# and '%' line, have no `.git` component, not be that project's directory, and be a directory or a regular file with one
# link that the operator or the sandbox account owns; the operator's secret-patterns file must load. `unlock` also
# refuses a path overlapping an enrolled operator's ai-tools configuration, since it grants the agent access. The helper
# lists what it will change, asks where the commands' contract asks, records each path's identity at the check,
# and changes a path only through a descriptor ai_tools_safe_paths__open_pinned_path pins to that identity at that path,
# reading the result back from it. A path that differs at the apply is named on a `not changed:` line, one whose change
# did not take on a `failed:` line with the mode it was left at, and the run exits 1 after the rest.
#
# What each direction does with each kind of path, why a '!' line refuses a lock and an uncovered secret-named path
# refuses an unlock, and what a lock does not stop, are secret-handling.rule.md's. Run by YOU through sudo,
# as `atr projects secrets lock|unlock` runs it (_ai_tools_secrets__print_usage states the command line); there is no
# sudoers rule for it. Installed 750 root:root.

set -euo pipefail

# The interpreter line and this PATH are the start every root helper shares (cli.rule.md, ref-section-g7c8).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

_ai_tools_secrets__log() { printf 'ai-tools-secrets: %s\n' "$*" >&2; }
# A leading message code (msg.lib.sh states the form) is printed on its own line ahead of the message, the shape
# tests/lib/harness.sh's assert_msg reads. Matched inline, since this helper reports before the library is loaded.
_ai_tools_secrets__warn() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: warn: %s\n' "$*" >&2
}
_ai_tools_secrets__die() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: error: %s\n' "$*" >&2; exit 1
}
# _ai_tools_secrets__die_usage: the die form for a command line the helper refuses to run, with the usage status 2.
_ai_tools_secrets__die_usage() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: error: %s\n' "$*" >&2; exit 2
}
# _ai_tools_secrets__record_refusal: a refusal of one path during the checks, which the run counts and ends on once
# every path is checked, so one run names each path it refuses.
_AI_TOOLS_SECRETS__REFUSAL_COUNT=0
_ai_tools_secrets__record_refusal() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: refused: %s\n' "$*" >&2
    _AI_TOOLS_SECRETS__REFUSAL_COUNT=$(( _AI_TOOLS_SECRETS__REFUSAL_COUNT + 1 ))
}
# _ai_tools_secrets__end_on_refusals: end the run when a refusal was recorded, before any path changes.
_ai_tools_secrets__end_on_refusals() {
    (( _AI_TOOLS_SECRETS__REFUSAL_COUNT == 0 )) \
        || _ai_tools_secrets__die "${_AI_TOOLS_SECRETS__REFUSAL_COUNT} path(s) refused, each on a line above -- no path was changed"
}

_ai_tools_secrets__print_usage() {
    cat >&2 <<'EOF'
usage: sudo ai-tools-secrets lock [--yes] [--] PATH...
       sudo ai-tools-secrets unlock [--] PATH...

  lock     make each PATH yours alone: a file 600, a directory 700,
           owner <you>:<you>; a path no secret pattern names is
           listed and asked about first, which --yes answers
  unlock   open each locked PATH to the agent: group ai-tools and
           the claim's ACL on the owner's permissions; the list is
           asked about once, and no option answers it
  -h, --help  show this help

Each PATH is the real path of a file or directory in one claimed,
enabled project. Exits 6 when you decline; no path is changed.
EOF
}

# ── Argument parsing ─────────────────────────────────────────────────────────
# _ai_tools_secrets__parse_arguments <argument>...: set _AI_TOOLS_SECRETS__DIRECTION, _AI_TOOLS_SECRETS__ASSUME_YES
# and _AI_TOOLS_SECRETS__NAMED_PATHS, or end the run with the usage status.
_ai_tools_secrets__parse_arguments() {
    local options_ended=false
    _AI_TOOLS_SECRETS__DIRECTION="${1-}"
    case "${_AI_TOOLS_SECRETS__DIRECTION}" in
        lock|unlock) shift ;;
        -h|--help)   _ai_tools_secrets__print_usage; exit 0 ;;
        *)           _ai_tools_secrets__print_usage
                     _ai_tools_secrets__die_usage MSG-X2X2 "takes lock or unlock first, not '${_AI_TOOLS_SECRETS__DIRECTION}'" ;;
    esac
    _AI_TOOLS_SECRETS__ASSUME_YES=false
    _AI_TOOLS_SECRETS__NAMED_PATHS=()
    while [[ $# -gt 0 ]]; do
        if ! ${options_ended}; then
            case "$1" in
                -y|--yes)
                    # The unlock question is the one control between the list and the change until a record of what was
                    # sealed where lets the helper check a path itself, so no option answers it.
                    [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == lock ]] \
                        || _ai_tools_secrets__die_usage MSG-K4K4 "unlock does not take --yes -- answer its question at a terminal"
                    _AI_TOOLS_SECRETS__ASSUME_YES=true; shift; continue ;;
                -h|--help) _ai_tools_secrets__print_usage; exit 0 ;;
                --)        options_ended=true; shift; continue ;;
                -*)        _ai_tools_secrets__print_usage; _ai_tools_secrets__die_usage MSG-R3Z6 "unknown option: $1" ;;
            esac
        fi
        _AI_TOOLS_SECRETS__NAMED_PATHS+=("$1"); shift
    done
    (( ${#_AI_TOOLS_SECRETS__NAMED_PATHS[@]} )) || {
        _ai_tools_secrets__print_usage
        _ai_tools_secrets__die_usage MSG-G2G8 "no path named -- ${_AI_TOOLS_SECRETS__DIRECTION} takes one or more paths"
    }
}

# _ai_tools_secrets__resolve_sandbox_account: set _AI_TOOLS_SECRETS__SANDBOX_UID and _AI_TOOLS_SECRETS__SANDBOX_GID,
# or end the run: the invoker check, the owner check and the unlock's read-back each compare a number against them,
# and a value that is not one would pass every comparison it is meant to fail.
_ai_tools_secrets__resolve_sandbox_account() {
    local group_entry=""
    _AI_TOOLS_SECRETS__SANDBOX_UID="$(id -u "@SANDBOX_USER@" 2>/dev/null)" || _AI_TOOLS_SECRETS__SANDBOX_UID=""
    group_entry="$(getent group "@SANDBOX_GROUP@" 2>/dev/null)" || group_entry=""
    _AI_TOOLS_SECRETS__SANDBOX_GID="$(cut -d: -f3 <<< "${group_entry}")"
    [[ "${_AI_TOOLS_SECRETS__SANDBOX_UID}" =~ ^[0-9]+$ && "${_AI_TOOLS_SECRETS__SANDBOX_GID}" =~ ^[0-9]+$ ]] \
        || _ai_tools_secrets__die MSG-X8R4 "the uid of @SANDBOX_USER@ or the gid of @SANDBOX_GROUP@ could not be read -- no path was changed; check the account with getent"
}

# _ai_tools_secrets__require_libraries: end the run when an installed library does not define a function this helper
# calls.
_ai_tools_secrets__require_libraries() {
    local required_function
    for required_function in ai_tools_log__sanitize ai_tools_safe_paths__open_pinned_path ai_tools_owner_only__lock_fd \
            ai_tools_owner_only__is_owner_only ai_tools_secret_patterns__load ai_tools_secret_patterns__is_exempt_path \
            ai_tools_secret_patterns__is_shipped_set_in_force ai_tools_conf__format_exclusion_line \
            ai_tools_project_permissions__build_acl_specification ai_tools_project_permissions__check_group_fd; do
        declare -F "${required_function}" >/dev/null \
            || _ai_tools_secrets__die MSG-Z5P9 "the installed libraries do not define ${required_function} -- no path was changed; reinstall ai-tools-base"
    done
}

# _ai_tools_secrets__format_path <path>: print <path> as a person reads it, through the allowlist sanitizer.
_ai_tools_secrets__format_path() { ai_tools_log__sanitize "$1"; }

# _ai_tools_secrets__resolve_project_root <path> <registry>: print the nearest directory an enabled line of <registry>
# names at <path> or enclosing it, and return 0; return 1 when none does or the registry does not load. The caller
# resolved the path's operator first, which already refused a path a '!' or '%' line covers.
_ai_tools_secrets__resolve_project_root() {
    local path="$1" registry="$2" directory nearest=""
    # shellcheck disable=SC2034  # filled through their names by the conf.lib.sh loader
    local -a allowed_directories=() exclusion_patterns=()
    ai_tools_conf__load_allowlist "${registry}" allowed_directories exclusion_patterns 2>/dev/null || return 1
    for directory in "${allowed_directories[@]}"; do
        if [[ "${path}" == "${directory}" || "${path}" == "${directory%/}/"* ]] && (( ${#directory} > ${#nearest} )); then
            nearest="${directory}"
        fi
    done
    [[ -n "${nearest}" ]] || return 1
    printf '%s' "${nearest}"
}

# ── The checks ───────────────────────────────────────────────────────────────
# _ai_tools_secrets__check_paths: read each named path once, without following a link, and keep what the apply holds it
# to -- its identity, its type and its mode -- in the _AI_TOOLS_SECRETS__CHECK_* arrays, and its name
# in _AI_TOOLS_SECRETS__NAMED_SET. The first path binds the operator and the project, and every other path must share
# both. A refusal is recorded and the next path read; the run ends after the last one when any was refused.
_ai_tools_secrets__check_paths() {
    local path shown real path_project identity link_count uid mode file_type
    _AI_TOOLS_SECRETS__OPERATOR="" _AI_TOOLS_SECRETS__PROJECT="" _AI_TOOLS_SECRETS__OPERATOR_HOME=""
    _AI_TOOLS_SECRETS__OPERATOR_GROUP="" _AI_TOOLS_SECRETS__OPERATOR_UID=""
    _AI_TOOLS_SECRETS__CHECK_PATHS=() _AI_TOOLS_SECRETS__CHECK_IDENTITIES=() _AI_TOOLS_SECRETS__CHECK_TYPES=()
    _AI_TOOLS_SECRETS__CHECK_MODES=()
    for path in "${_AI_TOOLS_SECRETS__NAMED_PATHS[@]}"; do
        shown="$(_ai_tools_secrets__format_path "${path}")"
        real=""
        if [[ "${path}" != /* ]] || ! real="$(realpath -e -- "${path}" 2>/dev/null)" || [[ "${real}" != "${path}" ]]; then
            if [[ -n "${real}" ]]; then
                _ai_tools_secrets__record_refusal MSG-U6M5 "not its own real path: ${shown} -- name $(_ai_tools_secrets__format_path "${real}")"
            else
                _ai_tools_secrets__record_refusal MSG-A5A2 "not an absolute path that exists: ${shown}"
            fi
            continue
        fi
        # The backstop refuses the whole run, as it does in every helper that takes a path (safe-paths.rule.md).
        ai_tools_safe_paths__assert_safe_target "${path}" "secrets ${_AI_TOOLS_SECRETS__DIRECTION}" || exit 3
        # unlock grants the agent access to the path, so a path overlapping an operator's configuration is refused
        # beside the backstop, as ai-tools-setfacl refuses it; a lock takes access away and does not read it.
        if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == unlock ]]; then
            ai_tools_safe_paths__assert_outside_operator_config "${path}" "secrets unlock" || exit 3
        fi
        # The whole path is read, ahead of the registry: a registry entry nested inside a `.git` directory would be
        # the nearest project, and the component that requires the refusal lies ahead of it.
        if [[ "${path}/" == */.git/* ]]; then
            _ai_tools_secrets__record_refusal MSG-B5F4 "at or inside a .git directory, which this command does not change: ${shown}"
            continue
        fi
        if ! ai_tools_operator__resolve_owner "${path}" \
                || ! path_project="$(_ai_tools_secrets__resolve_project_root "${path}" "${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}")"; then
            _ai_tools_secrets__record_refusal MSG-C5W9 "not in a claimed, enabled project, or a registry '!' or '%' line covers it: ${shown}"
            continue
        fi
        if [[ -z "${_AI_TOOLS_SECRETS__OPERATOR}" ]]; then
            _AI_TOOLS_SECRETS__OPERATOR="${PROJECTS_USER}" _AI_TOOLS_SECRETS__PROJECT="${path_project}"
            _AI_TOOLS_SECRETS__OPERATOR_HOME="${PROJECTS_HOME}" _AI_TOOLS_SECRETS__OPERATOR_GROUP="${PROJECTS_GROUP}"
            _AI_TOOLS_SECRETS__OPERATOR_UID="${PROJECTS_UID}"
        elif [[ "${PROJECTS_USER}" != "${_AI_TOOLS_SECRETS__OPERATOR}" || "${path_project}" != "${_AI_TOOLS_SECRETS__PROJECT}" ]]; then
            _ai_tools_secrets__record_refusal MSG-X9J7 "in another project: ${shown} is in $(_ai_tools_secrets__format_path "${path_project}"), and the first path in $(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PROJECT}") -- name the paths of one project in one run"
            continue
        fi
        if [[ "${path}" == "${path_project}" ]]; then
            _ai_tools_secrets__record_refusal MSG-W3N4 "the project's own directory, which a claim decides about: ${shown}"
            continue
        fi
        # %F is several words, so it is the last field.
        if ! IFS=' ' read -r identity link_count uid mode file_type \
                < <(LC_ALL=C stat -c '%d:%i %h %u %a %F' -- "${path}" 2>/dev/null); then
            _ai_tools_secrets__record_refusal MSG-M7E7 "could not be read: ${shown}"
            continue
        fi
        case "${file_type}" in
            directory) ;;
            "regular file"|"regular empty file")
                if (( link_count != 1 )); then
                    _ai_tools_secrets__record_refusal MSG-N5A5 "a hardlinked file, whose change would reach its other names: ${shown} (${link_count} links)"
                    continue
                fi ;;
            "symbolic link") _ai_tools_secrets__record_refusal MSG-X8C4 "a symbolic link: ${shown}"; continue ;;
            *)               _ai_tools_secrets__record_refusal MSG-C5D2 "neither a file nor a directory: ${shown} (${file_type})"; continue ;;
        esac
        if [[ "${uid}" != "${PROJECTS_UID}" && "${uid}" != "${_AI_TOOLS_SECRETS__SANDBOX_UID}" ]]; then
            _ai_tools_secrets__record_refusal MSG-S3Y4 "owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@: ${shown} (uid ${uid})"
            continue
        fi
        _AI_TOOLS_SECRETS__CHECK_PATHS+=("${path}") _AI_TOOLS_SECRETS__CHECK_IDENTITIES+=("${identity}")
        _AI_TOOLS_SECRETS__CHECK_TYPES+=("${file_type}") _AI_TOOLS_SECRETS__CHECK_MODES+=("${mode}")
        _AI_TOOLS_SECRETS__NAMED_SET["${path}"]=1
    done
    _ai_tools_secrets__end_on_refusals
}

# _ai_tools_secrets__end_on_failed_match <status> <path>: end the run when the classifier returned <status>, neither 0
# nor 1, for <path>: read either way, a match the library could not make would change a path the set does not decide.
_ai_tools_secrets__end_on_failed_match() {
    (( $1 <= 1 )) \
        || _ai_tools_secrets__die MSG-J6C8 "the secret-patterns match failed (status $1) for $(_ai_tools_secrets__format_path "$2") -- no path was changed; reinstall ai-tools-base"
}

# _ai_tools_secrets__classify <path>: run the classifier on <path>, and end the run on a match it could not make. Sets
# _AI_TOOLS_SECRETS__CLASSIFICATION_STATUS to its status, 0 or 1.
_ai_tools_secrets__classify() {
    _AI_TOOLS_SECRETS__CLASSIFICATION_STATUS=0
    ai_tools_secret_patterns__is_secret_path "$1" || _AI_TOOLS_SECRETS__CLASSIFICATION_STATUS=$?
    _ai_tools_secrets__end_on_failed_match "${_AI_TOOLS_SECRETS__CLASSIFICATION_STATUS}" "$1"
}

# _ai_tools_secrets__require_terminal <remedy>: end the run, with the printed list standing, when no question can be
# asked: an unanswered question is not a yes.
_ai_tools_secrets__require_terminal() {
    _ai_tools_secrets__has_terminal \
        || _ai_tools_secrets__die MSG-S2E8 "no terminal to answer the question about the paths above -- no path was changed; $1"
}

# _ai_tools_secrets__has_terminal: 0 when a question can be asked, the read ai-tools-lockdown makes.
_ai_tools_secrets__has_terminal() { [[ -t 0 ]] || { [[ -c /dev/tty ]] && { : < /dev/tty; } 2>/dev/null; }; }

# _ai_tools_secrets__print_row <path> <type> <note>: one listed path, absolute and sanitized, with its note.
_ai_tools_secrets__print_row() {
    local kind="[file]"
    [[ "$2" == directory ]] && kind="[dir] "
    printf '  %s %s%s\n' "${kind}" "$(_ai_tools_secrets__format_path "$1")" "${3:+  ($3)}" >&2
}

# ── lock: decide, list, ask ──────────────────────────────────────────────────
# _ai_tools_secrets__decide_lock: fill _AI_TOOLS_SECRETS__APPLY_INDEXES, list it, and ask where the contract asks. A '!'
# line refuses: the lock would not hold, since a save by rename leaves a new, shared file and no scan locks an exempt
# name again. A secret-named path and an owner-only one are locked without a question, as a scan would lock the first
# and the second is already the operator's alone; every other path is listed and asked about.
_ai_tools_secrets__decide_lock() {
    local index path exempt_status
    local -a asked_indexes=() notes=()
    for index in "${!_AI_TOOLS_SECRETS__CHECK_PATHS[@]}"; do
        path="${_AI_TOOLS_SECRETS__CHECK_PATHS[index]}"
        exempt_status=0
        ai_tools_secret_patterns__is_exempt_path "${path}" || exempt_status=$?
        _ai_tools_secrets__end_on_failed_match "${exempt_status}" "${path}"
        if (( exempt_status == 0 )); then
            _ai_tools_secrets__record_refusal MSG-P4Y4 "a '!' line covers it: $(_ai_tools_secrets__format_path "${path}") is covered by the line !$(_ai_tools_secrets__format_path "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}") of $(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PATTERNS_FILE}") -- a lock there does not hold, since a file saved by rename is created shared and no scan locks it again; remove or narrow that line first"
            continue
        fi
        _ai_tools_secrets__classify "${path}"
        if (( _AI_TOOLS_SECRETS__CLASSIFICATION_STATUS == 0 )); then
            notes[index]="secret-named ${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}"
        elif ai_tools_owner_only__is_owner_only "${_AI_TOOLS_SECRETS__CHECK_MODES[index]}"; then
            notes[index]="already owner-only"
        else
            notes[index]="no pattern names it"
            asked_indexes+=("${index}")
        fi
        _AI_TOOLS_SECRETS__APPLY_INDEXES+=("${index}")
    done
    _ai_tools_secrets__end_on_refusals
    _ai_tools_secrets__log "lock in $(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PROJECT}"), each path to ${_AI_TOOLS_SECRETS__OWNER}, a file 600 and a directory 700:"
    for index in "${_AI_TOOLS_SECRETS__APPLY_INDEXES[@]}"; do
        _ai_tools_secrets__print_row "${_AI_TOOLS_SECRETS__CHECK_PATHS[index]}" "${_AI_TOOLS_SECRETS__CHECK_TYPES[index]}" \
            "${notes[index]}"
    done
    if (( ${#asked_indexes[@]} )) && ! ${_AI_TOOLS_SECRETS__ASSUME_YES}; then
        _ai_tools_secrets__require_terminal "run it at a terminal, or with --yes"
        ai_tools_msg__confirm "Lock the ${#asked_indexes[@]} path(s) no pattern names as well?" n || {
            _ai_tools_secrets__log "declined -- no path was changed"
            ai_tools_log__info "lock in ${_AI_TOOLS_SECRETS__PROJECT} declined"
            exit 6
        }
    fi
}

# ── unlock: decide, list, ask ────────────────────────────────────────────────
# _ai_tools_secrets__format_exemption_remedy <path>: set _AI_TOOLS_SECRETS__EXEMPTION_LINE to the '!' line that covers
# <path> and _AI_TOOLS_SECRETS__EXEMPTION_REMEDY to what the operator writes. The line is printed only where the bytes
# a terminal shows are the line's own: the sanitizer turns a byte outside printable ASCII into `?`, a glob character
# in a '!' line, and the printed line would exempt every name it matches. Over a file whose own lines are not in force,
# the line alone would replace the shipped set and the loader would refuse it, so the remedy keeps that set first.
_ai_tools_secrets__format_exemption_remedy() {
    local line=""
    _AI_TOOLS_SECRETS__EXEMPTION_LINE="" _AI_TOOLS_SECRETS__EXEMPTION_REMEDY=""
    if ! line="$(ai_tools_conf__format_exclusion_line "$1")" \
            || [[ "$(_ai_tools_secrets__format_path "${line}")" != "${line}" ]]; then
        _AI_TOOLS_SECRETS__EXEMPTION_REMEDY="no '!' line for its name prints here as written, so rename it first"
        return 0
    fi
    _AI_TOOLS_SECRETS__EXEMPTION_LINE="${line}"
    if ai_tools_secret_patterns__is_shipped_set_in_force; then
        _AI_TOOLS_SECRETS__EXEMPTION_REMEDY="$(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PATTERNS_FILE}") holds no pattern of its own, and a '!' line written there alone replaces the shipped set -- append /usr/share/ai-tools/secret-patterns to it first, then this line:"
    else
        _AI_TOOLS_SECRETS__EXEMPTION_REMEDY="add this line to $(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PATTERNS_FILE}"), on a line of its own:"
    fi
}

# _ai_tools_secrets__decide_unlock: fill _AI_TOOLS_SECRETS__APPLY_INDEXES, list it, and ask. A path that is not
# owner-only is reported and left as it is. A path whose ACL names the sandbox account itself is refused, since
# that entry decides the account's access ahead of the group grant; it is left in place, as the operator's restriction.
# A path whose owner bits are empty is refused, since the grant is the owner's permissions and would leave it sealed.
# A secret-named path that no '!' line covers is refused with the line to add, since the next lockdown or claim would
# lock it again. A path under an owner-only directory the run does not name is refused, since the agent would not reach
# it through that directory.
_ai_tools_secrets__decide_unlock() {
    local index path mode directory directory_mode entry entry_status
    local -a notes=()
    for index in "${!_AI_TOOLS_SECRETS__CHECK_PATHS[@]}"; do
        path="${_AI_TOOLS_SECRETS__CHECK_PATHS[index]}" mode="${_AI_TOOLS_SECRETS__CHECK_MODES[index]}"
        if ! ai_tools_owner_only__is_owner_only "${mode}"; then
            _ai_tools_secrets__log "not locked, left as it is: $(_ai_tools_secrets__format_path "${path}") (mode ${mode})"
            continue
        fi
        entry_status=0
        entry="$(_ai_tools_secrets__read_sandbox_user_entry "${path}")" || entry_status=$?
        case "${entry_status}" in
            0) _ai_tools_secrets__record_refusal MSG-E5N4 "an ACL entry names @SANDBOX_USER@ itself, which decides its access ahead of the group an unlock grants: $(_ai_tools_secrets__format_path "${path}") carries ${entry} -- remove that entry first, or leave the path locked"
               continue ;;
            1) ;;
            *) _ai_tools_secrets__record_refusal MSG-D2F6 "its ACL could not be read: $(_ai_tools_secrets__format_path "${path}")"
               continue ;;
        esac
        if (( ( (8#${mode} >> 6) & 7 ) == 0 )); then
            _ai_tools_secrets__record_refusal MSG-B4E5 "its owner does not hold a permission on it, and an unlock gives the agent the owner's permissions: $(_ai_tools_secrets__format_path "${path}") (mode ${mode})"
            continue
        fi
        _ai_tools_secrets__classify "${path}"
        if (( _AI_TOOLS_SECRETS__CLASSIFICATION_STATUS == 0 )); then
            _ai_tools_secrets__format_exemption_remedy "${path}"
            _ai_tools_secrets__record_refusal MSG-R5B9 "secret-named and no '!' line covers it: $(_ai_tools_secrets__format_path "${path}") (${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}), which the next lockdown would lock again -- ${_AI_TOOLS_SECRETS__EXEMPTION_REMEDY}"
            [[ -z "${_AI_TOOLS_SECRETS__EXEMPTION_LINE}" ]] || printf '    %s\n' "${_AI_TOOLS_SECRETS__EXEMPTION_LINE}" >&2
            continue
        fi
        if [[ -n "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" ]]; then
            notes[index]="secret-named ${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}, covered by !$(_ai_tools_secrets__format_path "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}")"
        else
            notes[index]=""
        fi
        directory="${path%/*}"
        while [[ "${directory}" == "${_AI_TOOLS_SECRETS__PROJECT}" || "${directory}" == "${_AI_TOOLS_SECRETS__PROJECT}/"* ]]; do
            directory_mode="$(stat -c '%a' -- "${directory}" 2>/dev/null)" || directory_mode=""
            if [[ -z "${_AI_TOOLS_SECRETS__NAMED_SET[${directory}]-}" ]] && ai_tools_owner_only__is_owner_only "${directory_mode}"; then
                _ai_tools_secrets__record_refusal MSG-M9R2 "inside an owner-only directory the run does not name: $(_ai_tools_secrets__format_path "${path}") is inside $(_ai_tools_secrets__format_path "${directory}"), which the agent does not enter -- name that directory in the same run to open both"
                continue 2
            fi
            [[ "${directory}" != "${_AI_TOOLS_SECRETS__PROJECT}" ]] || break
            directory="${directory%/*}"
        done
        _AI_TOOLS_SECRETS__APPLY_INDEXES+=("${index}")
    done
    _ai_tools_secrets__end_on_refusals
    (( ${#_AI_TOOLS_SECRETS__APPLY_INDEXES[@]} )) || { _ai_tools_secrets__log "no locked path to open"; exit 0; }
    _ai_tools_secrets__log "open in $(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PROJECT}") to the agent -- group @SANDBOX_GROUP@ and the claim's ACL on the owner's permissions:"
    for index in "${_AI_TOOLS_SECRETS__APPLY_INDEXES[@]}"; do
        _ai_tools_secrets__print_row "${_AI_TOOLS_SECRETS__CHECK_PATHS[index]}" "${_AI_TOOLS_SECRETS__CHECK_TYPES[index]}" \
            "${notes[index]}"
    done
    _ai_tools_secrets__log "read each file first, with no session running: a session can move another file to a locked name"
    _ai_tools_secrets__require_terminal "run it at a terminal"
    ai_tools_msg__confirm "Open the ${#_AI_TOOLS_SECRETS__APPLY_INDEXES[@]} path(s) above to the agent?" n || {
        _ai_tools_secrets__log "declined -- no path was changed"
        ai_tools_log__info "unlock in ${_AI_TOOLS_SECRETS__PROJECT} declined"
        exit 6
    }
}

# ── Apply ────────────────────────────────────────────────────────────────────
# _ai_tools_secrets__unlock_fd <fd> <type>: give the agent the claim's grant on the pinned inode -- the sandbox group,
# setgid on a directory, a directory's default entries, and the claim's named entries under a mask of the owner's
# permissions, as ai-tools-setfacl writes them -- and decide the result with the claim's own comparison over the same
# descriptor (ai_tools_project_permissions__check_group_fd). On an owner-only inode the writes ahead of the access
# entries do not grant the agent access, so the access entries, one setxattr, are the write that grants, and they go
# last: a failure before them leaves the path sealed. Returns 0 with the mode read back
# in _AI_TOOLS_SECRETS__UNLOCKED_MODE; 1 with _AI_TOOLS_SECRETS__UNLOCK_DETAIL naming the call or the postcondition
# that failed.
_ai_tools_secrets__unlock_fd() {
    local fd="$1" file_type="$2" path="/proc/self/fd/$1" mask="" outcome="" detail="" mode=""
    _AI_TOOLS_SECRETS__UNLOCKED_MODE="" _AI_TOOLS_SECRETS__UNLOCK_DETAIL=""
    if ! ai_tools_project_permissions__get_owner_permissions mask "${AI_TOOLS_SAFE_PATHS__PINNED_MODE}"; then
        _AI_TOOLS_SECRETS__UNLOCK_DETAIL="its mode could not be read"; return 1
    fi
    if ! chgrp -- "@SANDBOX_GROUP@" "${path}" 2>/dev/null; then
        _AI_TOOLS_SECRETS__UNLOCK_DETAIL="the group change failed"; return 1
    fi
    if [[ "${file_type}" == directory ]]; then
        if ! chmod -- g+s "${path}" 2>/dev/null; then
            _AI_TOOLS_SECRETS__UNLOCK_DETAIL="the setgid bit was not set"; return 1
        fi
        if ! setfacl -d -m "${_AI_TOOLS_SECRETS__ACL_SPECIFICATION}" "${path}" 2>/dev/null; then
            _AI_TOOLS_SECRETS__UNLOCK_DETAIL="the default ACL write failed"; return 1
        fi
    fi
    if ! setfacl -n -m "${_AI_TOOLS_SECRETS__ACL_SPECIFICATION},mask::${mask}" "${path}" 2>/dev/null; then
        _AI_TOOLS_SECRETS__UNLOCK_DETAIL="the access ACL write failed"; return 1
    fi
    ai_tools_project_permissions__check_group_fd "${fd}" "${_AI_TOOLS_SECRETS__WORK_DIR}" \
        "${_AI_TOOLS_SECRETS__OPERATOR_UID}" "${_AI_TOOLS_SECRETS__SANDBOX_UID}" "${_AI_TOOLS_SECRETS__SANDBOX_GID}" \
        outcome detail
    if [[ "${outcome}" != match ]]; then
        _AI_TOOLS_SECRETS__UNLOCK_DETAIL="the read-back reads ${outcome}: ${detail}"; return 1
    fi
    if ! mode="$(stat -L -c '%a' -- "${path}" 2>/dev/null)"; then
        _AI_TOOLS_SECRETS__UNLOCK_DETAIL="its mode could not be read back"; return 1
    fi
    _AI_TOOLS_SECRETS__UNLOCKED_MODE="${mode}"
}

# _ai_tools_secrets__describe_failure <fd>: print the state a failed change left the pinned inode in -- its mode, its
# group, and whether the agent can reach it by its mode -- read from the descriptor, and return 0 when the inode is
# still owner-only, 1 when it is not, and 2 when the state could not be read.
_ai_tools_secrets__describe_failure() {
    local mode="" group=""
    if ! { IFS= read -r mode; IFS= read -r group; } < <(stat -L -c $'%a\n%G' -- "/proc/self/fd/$1" 2>/dev/null) \
            || [[ ! "${mode}" =~ ^[0-7]+$ ]]; then
        printf 'in a state that could not be read back'
        return 2
    fi
    group="$(_ai_tools_secrets__format_path "${group}")"
    if ai_tools_owner_only__is_owner_only "${mode}"; then
        printf 'owner-only at mode %s, group %s, so the agent was not given access' "${mode}" "${group}"
        return 0
    fi
    printf 'at mode %s, group %s, which the agent may reach' "${mode}" "${group}"
    return 1
}

# _ai_tools_secrets__read_sandbox_user_entry <path>: print the first access or default ACL entry of <path> naming
# the sandbox account's uid, and return 0; return 1 when the ACL holds none, and 2 when it could not be read. Such
# an entry decides that account's access ahead of every group entry (acl(5), the access check algorithm), so the group
# grant an unlock writes would not reach it; the claim's traverse grant writes one, `--x`, on a directory.
_ai_tools_secrets__read_sandbox_user_entry() {
    local acl="" line
    acl="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "$1" 2>/dev/null)" || return 2
    [[ -n "${acl}" ]] || return 2
    while IFS= read -r line; do
        if [[ "${line}" == "user:${_AI_TOOLS_SECRETS__SANDBOX_UID}:"* || "${line}" == "default:user:${_AI_TOOLS_SECRETS__SANDBOX_UID}:"* ]]; then
            printf '%s' "${line}"
            return 0
        fi
    done <<< "${acl}"
    return 1
}

# _ai_tools_secrets__order_for_apply: set _AI_TOOLS_SECRETS__ORDERED_INDEXES to _AI_TOOLS_SECRETS__APPLY_INDEXES,
# for unlock ordered by the depth of each path and then by the order named, so a directory is opened ahead of the paths
# under it. Computed in this shell, so no producer can stop part-way; a result that does not hold every index once ends
# the run before the first change.
_ai_tools_secrets__order_for_apply() {
    local index slashes
    local -i depth deepest=0
    local -A depth_of=()
    _AI_TOOLS_SECRETS__ORDERED_INDEXES=()
    if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" != unlock ]]; then
        _AI_TOOLS_SECRETS__ORDERED_INDEXES=("${_AI_TOOLS_SECRETS__APPLY_INDEXES[@]}")
        return 0
    fi
    for index in "${_AI_TOOLS_SECRETS__APPLY_INDEXES[@]}"; do
        slashes="${_AI_TOOLS_SECRETS__CHECK_PATHS[index]//[!\/]/}"
        depth_of["${index}"]="${#slashes}"
        (( ${#slashes} <= deepest )) || deepest="${#slashes}"
    done
    for (( depth = 0; depth <= deepest; depth++ )); do
        for index in "${_AI_TOOLS_SECRETS__APPLY_INDEXES[@]}"; do
            (( depth_of[${index}] != depth )) || _AI_TOOLS_SECRETS__ORDERED_INDEXES+=("${index}")
        done
    done
    (( ${#_AI_TOOLS_SECRETS__ORDERED_INDEXES[@]} == ${#_AI_TOOLS_SECRETS__APPLY_INDEXES[@]} )) \
        || _ai_tools_secrets__die "the order of the paths could not be read -- no path was changed"
}

# _ai_tools_secrets__find_unopened_ancestor <path>: print the nearest directory enclosing <path> inside the project
# that the run named and did not open, and return 0; return 1 when there is none. The checks refused a path
# under an owner-only directory the run does not name, so a named one is the only such ancestor, and the agent reaches
# a path through it only once it is open.
_ai_tools_secrets__find_unopened_ancestor() {
    local directory="${1%/*}"
    while [[ "${directory}" == "${_AI_TOOLS_SECRETS__PROJECT}/"* ]]; do
        if [[ -n "${_AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES[${directory}]-}" ]]; then
            printf '%s' "${directory}"
            return 0
        fi
        directory="${directory%/*}"
    done
    return 1
}

# _ai_tools_secrets__format_reopen_remedy <path>: print how the operator returns a path an unlock left partly open
# to a state the unlock completes from: lock it, then unlock it again. A '!' line covering <path> refuses the lock,
# so that line comes out of the operator's file for the lock and goes back ahead of the unlock.
_ai_tools_secrets__format_reopen_remedy() {
    local exempt_status=0
    ai_tools_secret_patterns__is_exempt_path "$1" || exempt_status=$?
    case "${exempt_status}" in
        0) printf "take the line !%s out of %s, lock it with atr projects secrets lock, put the line back, then unlock it again" \
               "$(_ai_tools_secrets__format_path "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}")" \
               "$(_ai_tools_secrets__format_path "${_AI_TOOLS_SECRETS__PATTERNS_FILE}")" ;;
        1) printf 'lock it with atr projects secrets lock, then unlock it again' ;;
        *) printf 'lock it with atr projects secrets lock, then unlock it again; the secret-patterns match failed (status %s), and a lock a line covers is refused' \
               "${exempt_status}" ;;
    esac
}

# _ai_tools_secrets__apply: change each path in _AI_TOOLS_SECRETS__ORDERED_INDEXES through a descriptor pinned
# to the identity recorded at the check, at the same path, and end the run non-zero after the rest when a path was
# skipped or its change failed. For unlock, a path under a named directory that did not open is skipped, and so is one
# whose owner bits or sandbox-account ACL entry changed since the list; a path the run does not depend on goes on.
# The caller declares _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES associative, which collects the directories not opened.
_ai_tools_secrets__apply() {
    local index path shown fd file_type pinned_uid result verb state apply_status describe_status line ancestor
    local entry_status changed_since_list
    local -a not_changed=()
    local -i changed=0
    for index in "${_AI_TOOLS_SECRETS__ORDERED_INDEXES[@]}"; do
        path="${_AI_TOOLS_SECRETS__CHECK_PATHS[index]}"
        shown="$(_ai_tools_secrets__format_path "${path}")"
        if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == unlock ]] \
                && ancestor="$(_ai_tools_secrets__find_unopened_ancestor "${path}")"; then
            [[ "${_AI_TOOLS_SECRETS__CHECK_TYPES[index]}" != directory ]] \
                || _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES["${path}"]=1
            not_changed+=("not changed: ${shown} -- the directory $(_ai_tools_secrets__format_path "${ancestor}") named with it was not opened, so the agent would not reach it")
            continue
        fi
        if ! ai_tools_safe_paths__open_pinned_path "${path}" "${_AI_TOOLS_SECRETS__CHECK_IDENTITIES[index]}"; then
            [[ "${_AI_TOOLS_SECRETS__CHECK_TYPES[index]}" != directory ]] \
                || _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES["${path}"]=1
            not_changed+=("not changed: ${shown} -- it is not the path listed")
            continue
        fi
        fd="${AI_TOOLS_SAFE_PATHS__PINNED_FD}" file_type="${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}"
        pinned_uid="${AI_TOOLS_SAFE_PATHS__PINNED_UID}"
        # unlock holds the path to what the checks read: owner-only with owner bits, and no ACL entry for the sandbox
        # account, which a read that fails does not show.
        changed_since_list=false
        if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == unlock ]]; then
            entry_status=0
            _ai_tools_secrets__read_sandbox_user_entry "/proc/self/fd/${fd}" >/dev/null || entry_status=$?
            if ! ai_tools_owner_only__is_owner_only "${AI_TOOLS_SAFE_PATHS__PINNED_MODE}" \
                    || (( ( (8#${AI_TOOLS_SAFE_PATHS__PINNED_MODE} >> 6) & 7 ) == 0 || entry_status != 1 )); then
                changed_since_list=true
            fi
        fi
        if ${changed_since_list} \
                || [[ "${pinned_uid}" != "${_AI_TOOLS_SECRETS__OPERATOR_UID}" && "${pinned_uid}" != "${_AI_TOOLS_SECRETS__SANDBOX_UID}" ]] \
                || { [[ "${file_type}" != directory ]] && (( AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT != 1 )); }; then
            exec {fd}<&-
            [[ "${file_type}" != directory ]] || _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES["${path}"]=1
            not_changed+=("not changed: ${shown} -- its owner, links, mode or ACL changed since the list")
            continue
        fi
        apply_status=0 _AI_TOOLS_SECRETS__UNLOCK_DETAIL=""
        if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == lock ]]; then
            ai_tools_owner_only__lock_fd "${fd}" "${file_type}" "${_AI_TOOLS_SECRETS__OPERATOR}" \
                "${_AI_TOOLS_SECRETS__OPERATOR_GROUP}" "${_AI_TOOLS_SECRETS__OPERATOR_UID}" || apply_status=$?
            result="${_AI_TOOLS_SECRETS__OWNER} ${AI_TOOLS_OWNER_ONLY__LOCK_MODE}" verb=locked
        else
            _ai_tools_secrets__unlock_fd "${fd}" "${file_type}" || apply_status=$?
            result="group @SANDBOX_GROUP@, mode ${_AI_TOOLS_SECRETS__UNLOCKED_MODE}" verb=opened
        fi
        if (( apply_status != 0 )); then
            describe_status=0
            state="$(_ai_tools_secrets__describe_failure "${fd}")" || describe_status=$?
            exec {fd}<&-
            [[ "${file_type}" != directory ]] || _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES["${path}"]=1
            if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == unlock ]] && (( describe_status != 0 )); then
                _ai_tools_secrets__warn MSG-U3E3 "the unlock of ${shown} did not take (${_AI_TOOLS_SECRETS__UNLOCK_DETAIL}), and it is left ${state} -- $(_ai_tools_secrets__format_reopen_remedy "${path}")"
            else
                _ai_tools_secrets__warn MSG-Y5C8 "the ${_AI_TOOLS_SECRETS__DIRECTION} of ${shown} did not take${_AI_TOOLS_SECRETS__UNLOCK_DETAIL:+ (${_AI_TOOLS_SECRETS__UNLOCK_DETAIL})}, and it is left ${state}"
            fi
            ai_tools_log__structured warning "${_AI_TOOLS_SECRETS__DIRECTION} of ${path} did not take, and it is left ${state}" \
                "AI_TOOLS_PATH=${path}" "AI_TOOLS_RESULT=failed"
            not_changed+=("failed: ${shown} -- left ${state}")
            continue
        fi
        exec {fd}<&-
        ai_tools_log__structured info "${verb} ${path} -> ${result}" "AI_TOOLS_PATH=${path}" "AI_TOOLS_RESULT=ok"
        printf '  %s %s  ->  %s\n' "${verb}" "${shown}" "${result}" >&2
        changed+=1
    done
    if (( ${#not_changed[@]} )); then
        for line in "${not_changed[@]}"; do printf '  %s\n' "${line}" >&2; done
        ai_tools_log__structured warning \
            "${_AI_TOOLS_SECRETS__DIRECTION} in ${_AI_TOOLS_SECRETS__PROJECT}: changed ${changed} path(s), skipped or failed ${#not_changed[@]}" \
            "AI_TOOLS_RESULT=failed"
        _ai_tools_secrets__die MSG-J3M3 "paths not changed as listed: ${#not_changed[@]}, each on a 'not changed:' or 'failed:' line -- check each, then name it again"
    fi
    ai_tools_log__structured info "${_AI_TOOLS_SECRETS__DIRECTION} in ${_AI_TOOLS_SECRETS__PROJECT}: changed ${changed} path(s)" \
        "AI_TOOLS_RESULT=ok"
    _ai_tools_secrets__log "changed ${changed} path(s)"
}

# _ai_tools_secrets__remove_work_dir: the EXIT trap's removal of the unlock's read-back directory.
_ai_tools_secrets__remove_work_dir() {
    [[ -z "${_AI_TOOLS_SECRETS__WORK_DIR:-}" ]] || rm -rf -- "${_AI_TOOLS_SECRETS__WORK_DIR}"
}

# ── The run ──────────────────────────────────────────────────────────────────
_ai_tools_secrets__parse_arguments "$@"
readonly _AI_TOOLS_SECRETS__DIRECTION _AI_TOOLS_SECRETS__ASSUME_YES _AI_TOOLS_SECRETS__NAMED_PATHS

[[ "${EUID}" -eq 0 ]] || _ai_tools_secrets__die MSG-E5A6 "run through sudo, as atr projects secrets ${_AI_TOOLS_SECRETS__DIRECTION} does"
_ai_tools_secrets__resolve_sandbox_account
readonly _AI_TOOLS_SECRETS__SANDBOX_UID _AI_TOOLS_SECRETS__SANDBOX_GID
# The invoker is read from the uid sudo sets, not from SUDO_USER, a name the caller can set (cli.rule.md).
[[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "${SUDO_UID}" != "${_AI_TOOLS_SECRETS__SANDBOX_UID}" ]] \
    || _ai_tools_secrets__die MSG-G2F6 "run by an operator through sudo, not by @SANDBOX_USER@ or by root directly -- no path was changed"

# Shared leveled logger: journald (always) + the root-only file /var/log/ai-tools/secrets.log. Required, fail-closed:
# this helper prints agent-named paths, so it needs ai_tools_log__sanitize.
AI_TOOLS_LOG_TAG="ai-tools-secrets"
AI_TOOLS_LOG_FILE="secrets.log"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/log.lib.sh
source /usr/local/lib/ai-tools/log.lib.sh || true
# Operator-identity resolver: a path's operator is the one whose registry covers it. A missing library leaves
# a fail-closed stub, so every path is refused as outside a project.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/operator.lib.sh
source /usr/local/lib/ai-tools/operator.lib.sh 2>/dev/null || ai_tools_operator__resolve_owner() { return 1; }
# The required libraries load bare under `set -e`, as every root helper's do (safe-paths.rule.md): the backstop
# and the pin, the lock and the strip, the yes/no question, the registry grammar, the classifier, and the claim's ACL
# and its comparison.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/safe-paths.lib.sh
source /usr/local/lib/ai-tools/safe-paths.lib.sh
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/owner-only.lib.sh
source /usr/local/lib/ai-tools/owner-only.lib.sh
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/msg.lib.sh
source /usr/local/lib/ai-tools/msg.lib.sh
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/conf.lib.sh
source /usr/local/lib/ai-tools/conf.lib.sh
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/secret-patterns.lib.sh
source /usr/local/lib/ai-tools/secret-patterns.lib.sh
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/project-permissions.lib.sh
source /usr/local/lib/ai-tools/project-permissions.lib.sh
_ai_tools_secrets__require_libraries
export AI_TOOLS_MSG_FULLWIDTH=1

declare -A _AI_TOOLS_SECRETS__NAMED_SET=()
_ai_tools_secrets__check_paths
readonly _AI_TOOLS_SECRETS__CHECK_PATHS _AI_TOOLS_SECRETS__CHECK_IDENTITIES _AI_TOOLS_SECRETS__CHECK_TYPES
readonly _AI_TOOLS_SECRETS__CHECK_MODES _AI_TOOLS_SECRETS__NAMED_SET

# The first path's operator and project are the run's: the per-run log context, and the secret-patterns file loaded.
PROJECTS_USER="${_AI_TOOLS_SECRETS__OPERATOR}" PROJECTS_HOME="${_AI_TOOLS_SECRETS__OPERATOR_HOME}"
PROJECTS_GROUP="${_AI_TOOLS_SECRETS__OPERATOR_GROUP}" PROJECTS_UID="${_AI_TOOLS_SECRETS__OPERATOR_UID}"
_AI_TOOLS_SECRETS__OWNER="${_AI_TOOLS_SECRETS__OPERATOR}:${_AI_TOOLS_SECRETS__OPERATOR_GROUP}"
readonly _AI_TOOLS_SECRETS__OPERATOR _AI_TOOLS_SECRETS__PROJECT _AI_TOOLS_SECRETS__OPERATOR_HOME
readonly _AI_TOOLS_SECRETS__OPERATOR_GROUP _AI_TOOLS_SECRETS__OPERATOR_UID _AI_TOOLS_SECRETS__OWNER
AI_TOOLS_LOG_OPERATOR="${_AI_TOOLS_SECRETS__OPERATOR}"
AI_TOOLS_LOG_PROJECT="${_AI_TOOLS_SECRETS__PROJECT}"
# A refused file does not leave a set in force, and every helper that changes a tree refuses before its first write
# (secret-handling.rule.md).
ai_tools_secret_patterns__load \
    || _ai_tools_secrets__die MSG-S5Z4 "the operator's secret-patterns file is refused, as the line above states -- no path was changed"
_AI_TOOLS_SECRETS__PATTERNS_FILE="$(ai_tools_secret_patterns__get_file_path)"
readonly _AI_TOOLS_SECRETS__PATTERNS_FILE

_AI_TOOLS_SECRETS__APPLY_INDEXES=()
if [[ "${_AI_TOOLS_SECRETS__DIRECTION}" == lock ]]; then
    _ai_tools_secrets__decide_lock
else
    _ai_tools_secrets__decide_unlock
    _AI_TOOLS_SECRETS__ACL_SPECIFICATION=""
    ai_tools_project_permissions__build_acl_specification _AI_TOOLS_SECRETS__ACL_SPECIFICATION \
            "${_AI_TOOLS_SECRETS__OPERATOR}" "@SANDBOX_GROUP@" \
        || _ai_tools_secrets__die MSG-F5J7 "project-permissions.lib.sh built no ACL specification for ${_AI_TOOLS_SECRETS__OPERATOR} -- no path was changed"
    readonly _AI_TOOLS_SECRETS__ACL_SPECIFICATION
    trap _ai_tools_secrets__remove_work_dir EXIT
    _AI_TOOLS_SECRETS__WORK_DIR="$(mktemp -d)" \
        || _ai_tools_secrets__die "no directory for the read-back could be created -- no path was changed"
    readonly _AI_TOOLS_SECRETS__WORK_DIR
fi
readonly _AI_TOOLS_SECRETS__APPLY_INDEXES
_ai_tools_secrets__order_for_apply
readonly _AI_TOOLS_SECRETS__ORDERED_INDEXES
declare -A _AI_TOOLS_SECRETS__UNOPENED_DIRECTORIES=()
_ai_tools_secrets__apply
