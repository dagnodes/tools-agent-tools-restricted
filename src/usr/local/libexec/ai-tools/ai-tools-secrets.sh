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
# and '%' line, be neither that project's directory nor at or inside a `.git` directory, and be a directory or a regular
# file with one link that the operator or the sandbox account owns; the operator's secret-patterns file must load.
# `unlock` also refuses a path overlapping an enrolled operator's ai-tools configuration, since it grants the agent
# access. The helper lists what it will change, asks where the commands' contract asks, records each path's identity
# at the check, and changes a path only through a descriptor ai_tools_safe_paths__open_pinned_path pins to that identity
# at that path. A path that differs at the apply is skipped and named, and the run exits 1.
#
# What each direction does with each kind of path, why a '!' line refuses a lock and an uncovered secret-named path
# refuses an unlock, and what a lock does not stop, are secret-handling.rule.md's. Run by YOU through sudo,
# as `atr projects secrets lock|unlock` runs it (usage() states the command line); there is no sudoers rule for it.
# Installed 750 root:root.

set -euo pipefail

# The interpreter line and this PATH are the start every root helper shares (cli.rule.md, ref-section-g7c8).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

log() { printf 'ai-tools-secrets: %s\n' "$*" >&2; }
# A leading message code (msg.lib.sh states the form) is printed on its own line ahead of the message, the shape
# tests/lib/harness.sh's assert_msg reads. Matched inline, since this helper reports before the library is loaded.
warn() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: warn: %s\n' "$*" >&2
}
die() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: error: %s\n' "$*" >&2; exit 1
}
# die_usage: die's form for a command line the helper refuses to run, with the usage status 2.
die_usage() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: error: %s\n' "$*" >&2; exit 2
}
# refuse: a refusal of one path during the checks, which the run counts and ends on once every path is checked, so one
# run names each path it refuses.
_ai_tools_secrets__refused=0
refuse() {
    local code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    printf 'ai-tools-secrets: refused: %s\n' "$*" >&2
    _ai_tools_secrets__refused=$(( _ai_tools_secrets__refused + 1 ))
}

usage() {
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
DIRECTION="${1-}"
case "${DIRECTION}" in
    lock|unlock) shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           usage; die_usage MSG-X2X2 "takes lock or unlock first, not '${DIRECTION}'" ;;
esac
readonly DIRECTION
ASSUME_YES=false
OPTIONS_ENDED=false
declare -a named_paths=()
while [[ $# -gt 0 ]]; do
    if ! ${OPTIONS_ENDED}; then
        case "$1" in
            -y|--yes)
                # The unlock question is the one control between the list and the change until a record of what was
                # sealed where lets the helper check a path itself, so no option answers it.
                [[ "${DIRECTION}" == lock ]] \
                    || die_usage MSG-K4K4 "unlock does not take --yes -- answer its question at a terminal"
                ASSUME_YES=true; shift; continue ;;
            -h|--help) usage; exit 0 ;;
            --)        OPTIONS_ENDED=true; shift; continue ;;
            -*)        usage; die_usage MSG-R3Z6 "unknown option: $1" ;;
        esac
    fi
    named_paths+=("$1"); shift
done
(( ${#named_paths[@]} )) || { usage; die_usage MSG-G2G8 "no path named -- ${DIRECTION} takes one or more paths"; }
readonly ASSUME_YES

# ── Guards ───────────────────────────────────────────────────────────────────
[[ "${EUID}" -eq 0 ]] || die MSG-E5A6 "run through sudo, as atr projects secrets ${DIRECTION} does"
# The invoker is read from the uid sudo sets, not from SUDO_USER, a name the caller can set (cli.rule.md).
SANDBOX_UID="$(id -u "@SANDBOX_USER@" 2>/dev/null || echo -1)"
readonly SANDBOX_UID
[[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "${SUDO_UID}" != "${SANDBOX_UID}" ]] \
    || die MSG-G2F6 "run by an operator through sudo, not by @SANDBOX_USER@ or by root directly -- no path was changed"
readonly SANDBOX_GROUP="@SANDBOX_GROUP@"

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
# and the pin, the lock and the strip, the yes/no question, the registry grammar, and the classifier.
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
for required_function in ai_tools_log__sanitize ai_tools_safe_paths__open_pinned_path ai_tools_owner_only__lock_fd \
        ai_tools_owner_only__is_owner_only ai_tools_secret_patterns__load ai_tools_secret_patterns__is_exempt_path \
        ai_tools_conf__format_exclusion_line ai_tools_project_permissions__build_acl_specification; do
    declare -F "${required_function}" >/dev/null \
        || die MSG-Z5P9 "the installed libraries do not define ${required_function} -- no path was changed; reinstall ai-tools-base"
done
export AI_TOOLS_MSG_FULLWIDTH=1

# _ai_tools_secrets__show <path>: print <path> as a person reads it, through the allowlist sanitizer.
_ai_tools_secrets__show() { ai_tools_log__sanitize "$1"; }

# _ai_tools_secrets__find_project <path> <registry>: print the nearest directory an enabled line of <registry> names
# at <path> or enclosing it, and return 0; return 1 when none does or the registry does not load. The caller resolved
# the path's operator first, which already refused a path a '!' or '%' line covers.
_ai_tools_secrets__find_project() {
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
# Each path is read once, without following a link, and what the apply holds it to is kept: its identity, its type
# and its mode. The first path binds the operator and the project, and every other path must share both.
OPERATOR="" PROJECT="" OPERATOR_HOME="" OPERATOR_GROUP="" OPERATOR_UID=""
declare -a check_paths=() check_identities=() check_types=() check_modes=()
declare -A is_named=()
for path in "${named_paths[@]}"; do
    shown="$(_ai_tools_secrets__show "${path}")"
    real=""
    if [[ "${path}" != /* ]] || ! real="$(realpath -e -- "${path}" 2>/dev/null)" || [[ "${real}" != "${path}" ]]; then
        if [[ -n "${real}" ]]; then
            refuse MSG-U6M5 "not its own real path: ${shown} -- name $(_ai_tools_secrets__show "${real}")"
        else
            refuse MSG-A5A2 "not an absolute path that exists: ${shown}"
        fi
        continue
    fi
    # The backstop refuses the whole run, as it does in every helper that takes a path (safe-paths.rule.md).
    ai_tools_safe_paths__assert_safe_target "${path}" "secrets ${DIRECTION}" || exit 3
    # unlock grants the agent access to the path, so a path overlapping an operator's configuration is refused beside
    # the backstop, as ai-tools-setfacl refuses it; a lock takes access away and does not read it.
    if [[ "${DIRECTION}" == unlock ]]; then
        ai_tools_safe_paths__assert_outside_operator_config "${path}" "secrets unlock" || exit 3
    fi
    if ! ai_tools_operator__resolve_owner "${path}" \
            || ! path_project="$(_ai_tools_secrets__find_project "${path}" "${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}")"; then
        refuse MSG-C5W9 "not in a claimed, enabled project, or a registry '!' or '%' line covers it: ${shown}"
        continue
    fi
    if [[ -z "${OPERATOR}" ]]; then
        OPERATOR="${PROJECTS_USER}" PROJECT="${path_project}" OPERATOR_HOME="${PROJECTS_HOME}"
        OPERATOR_GROUP="${PROJECTS_GROUP}" OPERATOR_UID="${PROJECTS_UID}"
    elif [[ "${PROJECTS_USER}" != "${OPERATOR}" || "${path_project}" != "${PROJECT}" ]]; then
        refuse MSG-X9J7 "in another project: ${shown} is in $(_ai_tools_secrets__show "${path_project}"), and the first path in $(_ai_tools_secrets__show "${PROJECT}") -- name the paths of one project in one run"
        continue
    fi
    if [[ "${path}" == "${path_project}" ]]; then
        refuse MSG-W3N4 "the project's own directory, which a claim decides about: ${shown}"
        continue
    fi
    if [[ "/${path#"${path_project}"/}/" == */.git/* ]]; then
        refuse MSG-B5F4 "at or inside a .git directory, which this command does not change: ${shown}"
        continue
    fi
    # %F is several words, so it is the last field.
    if ! IFS=' ' read -r identity links uid mode ftype < <(LC_ALL=C stat -c '%d:%i %h %u %a %F' -- "${path}" 2>/dev/null); then
        refuse MSG-M7E7 "could not be read: ${shown}"
        continue
    fi
    case "${ftype}" in
        directory) ;;
        "regular file"|"regular empty file")
            if (( links != 1 )); then
                refuse MSG-N5A5 "a hardlinked file, whose change would reach its other names: ${shown} (${links} links)"
                continue
            fi ;;
        "symbolic link") refuse MSG-X8C4 "a symbolic link: ${shown}"; continue ;;
        *)               refuse MSG-C5D2 "neither a file nor a directory: ${shown} (${ftype})"; continue ;;
    esac
    if [[ "${uid}" != "${PROJECTS_UID}" && "${uid}" != "${SANDBOX_UID}" ]]; then
        refuse MSG-S3Y4 "owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@: ${shown} (uid ${uid})"
        continue
    fi
    check_paths+=("${path}"); check_identities+=("${identity}"); check_types+=("${ftype}"); check_modes+=("${mode}")
    is_named["${path}"]=1
done
(( _ai_tools_secrets__refused == 0 )) \
    || die "${_ai_tools_secrets__refused} path(s) refused, each on a line above -- no path was changed"

# The first path's operator and project are the run's: the per-run log context, and the secret-patterns file loaded.
PROJECTS_USER="${OPERATOR}" PROJECTS_HOME="${OPERATOR_HOME}" PROJECTS_GROUP="${OPERATOR_GROUP}" PROJECTS_UID="${OPERATOR_UID}"
readonly OPERATOR PROJECT OWNER="${OPERATOR}:${OPERATOR_GROUP}"
AI_TOOLS_LOG_OPERATOR="${OPERATOR}"
AI_TOOLS_LOG_PROJECT="${PROJECT}"
# A refused file does not leave a set in force, and every helper that changes a tree refuses before its first write
# (secret-handling.rule.md).
ai_tools_secret_patterns__load \
    || die MSG-S5Z4 "the operator's secret-patterns file is refused, as the line above states -- no path was changed"
PATTERNS_FILE="$(ai_tools_secret_patterns__get_file_path)"
readonly PATTERNS_FILE

# _ai_tools_secrets__end_on_failed_match <status> <path>: end the run when the classifier returned <status>, neither 0
# nor 1, for <path>: read either way, a match the library could not make would change a path the set does not decide.
_ai_tools_secrets__end_on_failed_match() {
    (( $1 <= 1 )) \
        || die MSG-J6C8 "the secret-patterns match failed (status $1) for $(_ai_tools_secrets__show "$2") -- no path was changed; reinstall ai-tools-base"
}

# _ai_tools_secrets__classify <path>: run the classifier on <path>, and end the run on a match it could not make. Sets
# _ai_tools_secrets__secret_status to its status, 0 or 1.
_ai_tools_secrets__classify() {
    _ai_tools_secrets__secret_status=0
    ai_tools_secret_patterns__is_secret_path "$1" || _ai_tools_secrets__secret_status=$?
    _ai_tools_secrets__end_on_failed_match "${_ai_tools_secrets__secret_status}" "$1"
}

# _ai_tools_secrets__require_terminal <remedy>: end the run, with the printed list standing, when no question can be
# asked: an unanswered question is not a yes.
_ai_tools_secrets__require_terminal() {
    _ai_tools_secrets__has_terminal \
        || die MSG-S2E8 "no terminal to answer the question about the paths above -- no path was changed; $1"
}

# _ai_tools_secrets__has_terminal: 0 when a question can be asked, the read ai-tools-lockdown makes.
_ai_tools_secrets__has_terminal() { [[ -t 0 ]] || { [[ -c /dev/tty ]] && { : < /dev/tty; } 2>/dev/null; }; }

# _ai_tools_secrets__print_row <path> <type> <note>: one listed path, absolute and sanitized, with its note.
_ai_tools_secrets__print_row() {
    local kind="[file]"
    [[ "$2" == directory ]] && kind="[dir] "
    printf '  %s %s%s\n' "${kind}" "$(_ai_tools_secrets__show "$1")" "${3:+  ($3)}" >&2
}

# ── lock: decide, list, ask ──────────────────────────────────────────────────
# A '!' line refuses: the lock would not hold, since a save by rename leaves a new, shared file and no scan locks
# an exempt name again. A secret-named path and an owner-only one are locked without a question, as a scan would lock
# the first and the second is already the operator's alone; every other path is listed and asked about.
declare -a apply_indexes=() asked_indexes=() notes=()
if [[ "${DIRECTION}" == lock ]]; then
    for index in "${!check_paths[@]}"; do
        path="${check_paths[index]}"
        exempt_status=0
        ai_tools_secret_patterns__is_exempt_path "${path}" || exempt_status=$?
        _ai_tools_secrets__end_on_failed_match "${exempt_status}" "${path}"
        case "${exempt_status}" in
            0) refuse MSG-P4Y4 "a '!' line covers it: $(_ai_tools_secrets__show "${path}") is covered by the line !$(_ai_tools_secrets__show "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}") of $(_ai_tools_secrets__show "${PATTERNS_FILE}") -- a lock there does not hold, since a file saved by rename is created shared and no scan locks it again; remove or narrow that line first"
               continue ;;
        esac
        _ai_tools_secrets__classify "${path}"
        if (( _ai_tools_secrets__secret_status == 0 )); then
            notes[index]="secret-named ${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}"
        elif ai_tools_owner_only__is_owner_only "${check_modes[index]}"; then
            notes[index]="already owner-only"
        else
            notes[index]="no pattern names it"
            asked_indexes+=("${index}")
        fi
        apply_indexes+=("${index}")
    done
    (( _ai_tools_secrets__refused == 0 )) \
        || die "${_ai_tools_secrets__refused} path(s) refused, each on a line above -- no path was changed"
    log "lock in $(_ai_tools_secrets__show "${PROJECT}"), each path to ${OWNER}, a file 600 and a directory 700:"
    for index in "${apply_indexes[@]}"; do
        _ai_tools_secrets__print_row "${check_paths[index]}" "${check_types[index]}" "${notes[index]}"
    done
    if (( ${#asked_indexes[@]} )) && ! ${ASSUME_YES}; then
        _ai_tools_secrets__require_terminal "run it at a terminal, or with --yes"
        ai_tools_msg__confirm "Lock the ${#asked_indexes[@]} path(s) no pattern names as well?" n \
            || { log "declined -- no path was changed"; ai_tools_log__info "lock in ${PROJECT} declined"; exit 6; }
    fi
fi

# ── unlock: decide, list, ask ────────────────────────────────────────────────
# A path that is not owner-only is reported and left as it is. A secret-named path that no '!' line covers is refused
# with the line to add, since the next lockdown or claim would lock it again. A path under an owner-only directory
# the run does not name is refused, since the agent would not reach it through that directory.
if [[ "${DIRECTION}" == unlock ]]; then
    for index in "${!check_paths[@]}"; do
        path="${check_paths[index]}"
        if ! ai_tools_owner_only__is_owner_only "${check_modes[index]}"; then
            log "not locked, left as it is: $(_ai_tools_secrets__show "${path}") (mode ${check_modes[index]})"
            continue
        fi
        _ai_tools_secrets__classify "${path}"
        if (( _ai_tools_secrets__secret_status == 0 )); then
            exemption_line=""
            if exemption_line="$(ai_tools_conf__format_exclusion_line "${path}")"; then
                remedy="add this line to $(_ai_tools_secrets__show "${PATTERNS_FILE}") first:"
            else
                remedy="its name cannot be written as a '!' line, so rename it first"
            fi
            refuse MSG-R5B9 "secret-named and no '!' line covers it: $(_ai_tools_secrets__show "${path}") (${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}), which the next lockdown would lock again -- ${remedy}"
            [[ -z "${exemption_line}" ]] || printf '    %s\n' "$(_ai_tools_secrets__show "${exemption_line}")" >&2
            continue
        fi
        if [[ -n "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" ]]; then
            notes[index]="secret-named ${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}, covered by !$(_ai_tools_secrets__show "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}")"
        else
            notes[index]=""
        fi
        directory="${path%/*}"
        while [[ "${directory}" == "${PROJECT}" || "${directory}" == "${PROJECT}/"* ]]; do
            directory_mode="$(stat -c '%a' -- "${directory}" 2>/dev/null)" || directory_mode=""
            if [[ -z "${is_named[${directory}]-}" ]] && ai_tools_owner_only__is_owner_only "${directory_mode}"; then
                refuse MSG-M9R2 "inside an owner-only directory the run does not name: $(_ai_tools_secrets__show "${path}") is inside $(_ai_tools_secrets__show "${directory}"), which the agent does not enter -- name that directory in the same run to open both"
                continue 2
            fi
            [[ "${directory}" != "${PROJECT}" ]] || break
            directory="${directory%/*}"
        done
        apply_indexes+=("${index}")
    done
    (( _ai_tools_secrets__refused == 0 )) \
        || die "${_ai_tools_secrets__refused} path(s) refused, each on a line above -- no path was changed"
    (( ${#apply_indexes[@]} )) || { log "no locked path to open"; exit 0; }
    log "open in $(_ai_tools_secrets__show "${PROJECT}") to the agent -- group ${SANDBOX_GROUP} and the claim's ACL on the owner's permissions:"
    for index in "${apply_indexes[@]}"; do
        _ai_tools_secrets__print_row "${check_paths[index]}" "${check_types[index]}" "${notes[index]}"
    done
    log "read each file first, with no session running: a session can move another file to a locked name"
    _ai_tools_secrets__require_terminal "run it at a terminal"
    ai_tools_msg__confirm "Open the ${#apply_indexes[@]} path(s) above to the agent?" n \
        || { log "declined -- no path was changed"; ai_tools_log__info "unlock in ${PROJECT} declined"; exit 6; }
fi

# ── Apply ────────────────────────────────────────────────────────────────────
# Each path is pinned to the identity recorded at the check, at the same path, and re-read from the descriptor: a path
# that differs is skipped and named, and the run ends non-zero.
ACL_SPEC=""
if [[ "${DIRECTION}" == unlock ]] \
        && ! ai_tools_project_permissions__build_acl_specification ACL_SPEC "${OPERATOR}" "${SANDBOX_GROUP}"; then
    die MSG-F5J7 "project-permissions.lib.sh built no ACL specification for ${OPERATOR} -- no path was changed"
fi
readonly ACL_SPEC

# _ai_tools_secrets__open <fd> <type>: give the agent the claim's grant on the pinned inode -- the sandbox group, setgid
# on a directory, the claim's named entries under a mask of the owner's permissions, and a directory's default entries,
# as ai-tools-setfacl writes them -- and read the group and the mode back. Returns 0 opened, 1 otherwise.
_ai_tools_secrets__open() {
    local fd="$1" ftype="$2" path="/proc/self/fd/$1" mask="" now_group now_mode owner_bits
    ai_tools_project_permissions__get_owner_permissions mask "${AI_TOOLS_SAFE_PATHS__PINNED_MODE}" || return 1
    chgrp -- "${SANDBOX_GROUP}" "${path}" 2>/dev/null || return 1
    if [[ "${ftype}" == directory ]]; then chmod -- g+s "${path}" 2>/dev/null || return 1; fi
    setfacl -n -m "${ACL_SPEC},mask::${mask}" "${path}" 2>/dev/null || return 1
    if [[ "${ftype}" == directory ]]; then setfacl -d -m "${ACL_SPEC}" "${path}" 2>/dev/null || return 1; fi
    IFS=' ' read -r now_group now_mode < <(stat -L -c '%G %a' -- "${path}" 2>/dev/null) || return 1
    [[ "${now_group}" == "${SANDBOX_GROUP}" && "${now_mode}" =~ ^[0-7]+$ ]] || return 1
    owner_bits=$(( (8#${now_mode} >> 6) & 7 ))
    (( ( (8#${now_mode} >> 3) & 7 ) == owner_bits && (8#${now_mode} & 7) == 0 )) || return 1
    [[ "${ftype}" != directory ]] || (( 8#${now_mode} & 8#2000 )) || return 1
    _ai_tools_secrets__opened_mode="${now_mode}"
}

# Directories are opened parents first, so a file named beside its owner-only directory is reached through it.
declare -a ordered_indexes=()
if [[ "${DIRECTION}" == unlock ]]; then
    mapfile -t ordered_indexes < <(for index in "${apply_indexes[@]}"; do
        depth="${check_paths[index]//[!\/]/}"; printf '%d\t%d\n' "${#depth}" "${index}"
    done | LC_ALL=C sort -n -k1,1 -k2,2 | cut -f2)
else
    ordered_indexes=("${apply_indexes[@]}")
fi

declare -a not_changed=()
declare -i changed=0
for index in "${ordered_indexes[@]}"; do
    path="${check_paths[index]}"
    shown="$(_ai_tools_secrets__show "${path}")"
    if ! ai_tools_safe_paths__open_pinned_path "${path}" "${check_identities[index]}"; then
        not_changed+=("${shown} -- it is not the path listed")
        continue
    fi
    fd="${AI_TOOLS_SAFE_PATHS__PINNED_FD}" ftype="${AI_TOOLS_SAFE_PATHS__PINNED_TYPE}"
    if [[ "${AI_TOOLS_SAFE_PATHS__PINNED_UID}" != "${OPERATOR_UID}" && "${AI_TOOLS_SAFE_PATHS__PINNED_UID}" != "${SANDBOX_UID}" ]] \
            || { [[ "${ftype}" != directory ]] && (( AI_TOOLS_SAFE_PATHS__PINNED_LINK_COUNT != 1 )); } \
            || { [[ "${DIRECTION}" == unlock ]] && ! ai_tools_owner_only__is_owner_only "${AI_TOOLS_SAFE_PATHS__PINNED_MODE}"; }; then
        exec {fd}<&-
        not_changed+=("${shown} -- its owner, links or mode changed since the list")
        continue
    fi
    if [[ "${DIRECTION}" == lock ]]; then
        apply_status=0
        ai_tools_owner_only__lock_fd "${fd}" "${ftype}" "${OPERATOR}" "${OPERATOR_GROUP}" "${OPERATOR_UID}" \
            || apply_status=$?
        result="${OWNER} ${AI_TOOLS_OWNER_ONLY__LOCK_MODE}" verb=locked
    else
        apply_status=0
        _ai_tools_secrets__open "${fd}" "${ftype}" || apply_status=$?
        result="group ${SANDBOX_GROUP}, mode ${_ai_tools_secrets__opened_mode}" verb=opened
    fi
    exec {fd}<&-
    if (( apply_status != 0 )); then
        warn MSG-Y5C8 "the ${DIRECTION} of ${shown} did not take; its read-back differs from the change, or a call failed"
        not_changed+=("${shown} -- the change did not take")
        continue
    fi
    ai_tools_log__structured info "${verb} ${path} -> ${result}" "AI_TOOLS_PATH=${path}" "AI_TOOLS_RESULT=ok"
    printf '  %s %s  ->  %s\n' "${verb}" "${shown}" "${result}" >&2
    changed+=1
done

if (( ${#not_changed[@]} )); then
    for line in "${not_changed[@]}"; do printf '  not changed: %s\n' "${line}" >&2; done
    ai_tools_log__structured warning \
        "${DIRECTION} in ${PROJECT}: changed ${changed} path(s), skipped ${#not_changed[@]}" "AI_TOOLS_RESULT=failed"
    die MSG-J3M3 "paths not changed: ${#not_changed[@]}, each on a 'not changed:' line -- check each, then name it again"
fi
ai_tools_log__structured info "${DIRECTION} in ${PROJECT}: changed ${changed} path(s)" "AI_TOOLS_RESULT=ok"
log "changed ${changed} path(s)"
