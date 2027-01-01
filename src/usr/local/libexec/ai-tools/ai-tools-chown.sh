#!/usr/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/libexec/ai-tools/ai-tools-chown
# Restores operator:ai-tools ownership on files and directories an agent session created or overwrote. Invoked as root
# by the ai-tools-handback daemon (ai_tools_handback_t) when a session's hooks, or ai-tools-run's session-end sweep
# for an agent that declares none, send a CHOWN request over the handback socket. Accepts a single regular-file
# or directory target; for directories it strips world bits while preserving group rwx so the agent can keep working
# in a dir it created, and keeps a directory's mask where raising it would give another account's ACL entry a permission
# (ownership-and-hooks.rule.md). An interactive invocation confirms per path; `--yes` skips that for a batch caller
# (ai-tools-reclaim) that already confirmed its whole set.
#
# Matches the path against the `@`, `!` and `%` lines of the project registry its owner resolution read
# (ai_tools_operator__resolve_owner, operator.lib.sh), and does not read the file a second time. The registry is
# the operator's own 600 file, `~/.config/ai-tools/project-registry`, or `~/.config/ai-tools/allowed-projects` until it
# is migrated -- root reads it on ai-tools' behalf. A registry the loader refuses, a line the grammar refuses
# among the reasons, does not cover any path, so the path is left sandbox-owned.
#
# Invocation: the handback socket's CHOWN verb (ai-tools-handback daemon, root).
#   Not a sudo target -- ai-tools has no sudo rights (the session runs under NNP,
#   which drops sudo's SUID bit).
#
# Exit status: 0 for a path handed back, a directory whose mask it kept among them, and for one left as it was -- gone,
# owned by no operator, excluded, hardlinked, neither a regular file nor a directory, not sandbox-owned, declined
# at the prompt, or changed between the checks and the apply; 1 for a path whose owner resolved and that none
# of the published directories covers, which takes an operator.lib.sh that does not publish them, for a write
# whose owner, group or mode did not take, and for a refusal that names its cause; 2 for a usage error; 3
# for a protected path, or a required library that loads without the function this helper calls; 4 for a path the kernel
# refused to open for the pin, which stays sandbox-owned.
#
# Installed 750 root:root, so only root runs it. Its domain rule is ownership-and-hooks.rule.md.

set -euo pipefail

# The interpreter line and this PATH are the start every root helper shares (cli.rule.md, ref-section-g7c8).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Every refusal and the one NOTICE this helper emits print through this pair, so the component prefix is stated once
# here instead of at each site. A leading message code (msg.lib.sh states the form) is printed on its own line ahead
# of the message, the shape tests/lib/harness.sh's assert_msg reads. Matched inline, since this helper reports
# before msg.lib.sh is loaded. The printed text is left in _warn_text, and its code in _warn_code, for a site that also
# records the situation through log.lib.sh: the log call passes the variable, so the code literal stays at the emit call
# the reference index reads as its definition
# (messaging.rule.md).
_warn_text="" _warn_code=""
warn() {
    local IFS=' ' code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    _warn_text="$*" _warn_code="${code}"
    printf 'ai-tools-chown: %s\n' "${_warn_text}" >&2
}
# die exits 1; a refusal that carries another status calls warn and exits with that status.
die() { warn "$@"; exit 1; }
# die_unsourced <lib> -- one situation for every library this helper requires, as in install.sh: the remedy (reinstall
# the libraries) is the same whichever one is missing.
die_unsourced() { die MSG-E6Y4 "FATAL: cannot source ${1}"; }

# Args: an optional --yes flag (anywhere) skips the interactive per-path confirmation --
# a batch caller (ai-tools-reclaim) that already took ONE confirmation for the whole set passes it so a long walk
# does not re-ask per path. The remaining argument is the path.
ASSUME_YES=false
TARGET=""
for arg in "$@"; do
    case "${arg}" in
        -y|--yes) ASSUME_YES=true ;;
        -*) warn MSG-N5C5 "unknown option: ${arg}"; exit 2 ;;
        *)  if [[ -z "${TARGET}" ]]; then
                TARGET="${arg}"
            else
                warn MSG-B6M8 "too many arguments"; exit 2
            fi ;;
    esac
done
[[ -n "${TARGET}" ]] \
    || { printf 'usage: ai-tools-chown [-y|--yes] <absolute-path>\n' >&2; exit 2; }
readonly TARGET ASSUME_YES

# Operator-identity resolver (operator.lib.sh): resolves the operator that owns a path. A missing lib leaves
# ai_tools_operator__resolve_owner a fail-closed stub, so the path is left ai-tools-owned rather than handed back
# unclassified.
readonly OPERATOR_LIB="/usr/local/lib/ai-tools/operator.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/operator.lib.sh
source "${OPERATOR_LIB}" 2>/dev/null || ai_tools_operator__resolve_owner() { return 1; }

# Shared leveled logger: journald (always) + the root-only file /var/log/ai-tools/chown.log. Best-effort -- a no-op
# fallback keeps the helper working if the lib is missing.
AI_TOOLS_LOG_TAG="ai-tools-chown"
AI_TOOLS_LOG_FILE="chown.log"
readonly LOG_LIB="/usr/local/lib/ai-tools/log.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/log.lib.sh
# Required, fail-closed: this helper prints agent-named paths to stderr and the log, so it needs ai_tools_log__sanitize
# -- a missing logger must refuse, not emit an agent path raw.
if ! source "${LOG_LIB}"; then
    die_unsourced "${LOG_LIB}"
fi

# Shared secret-name matcher, sourced (not executed) so every helper classifies a path by the same set from the same
# config file (the operator's secret-patterns, resolved via the operator identity). Required and fail-closed: exiting
# non-zero here skips this path's handback, which secret-handling.rule.md states is the safe outcome -- the path stays
# ai-tools-owned instead of being handed back unclassified.
readonly SECRET_PATTERNS_LIB="/usr/local/lib/ai-tools/secret-patterns.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/secret-patterns.lib.sh
if ! source "${SECRET_PATTERNS_LIB}"; then
    die_unsourced "${SECRET_PATTERNS_LIB}"
fi

# Which paths the operator sealed, and what may be stripped from one (owner-only.lib.sh, the reference for the seal
# and the strip alike). Required and fail-closed like safe-paths.lib.sh: an unusable library must not leave
# a quarantined secret carrying the residue that would re-expose it.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/owner-only.lib.sh
source /usr/local/lib/ai-tools/owner-only.lib.sh
if ! declare -F ai_tools_owner_only__strip_sandbox_residue >/dev/null 2>&1; then
    warn MSG-V6P4 "FATAL: owner-only.lib.sh defines no residue strip"
    exit 3
fi

# The calculation of a permission a mask would give another account's ACL entry (project-permissions.lib.sh), the one
# the claim's walks decide from, read here for a directory's mask. Required and fail-closed: without it the helper
# cannot tell a directory whose mask it must keep from one it may raise.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/project-permissions.lib.sh
source /usr/local/lib/ai-tools/project-permissions.lib.sh 2>/dev/null || true
if ! declare -F ai_tools_project_permissions__find_entry_gaining_permissions >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__get_exempt_group_id >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__read_operators_group_id >/dev/null 2>&1; then
    # The same library defect ai-tools-setfacl reports under this code: DEFINED there and cited here from a format
    # string (messaging.rule.md's twin rule).
    printf 'MSG-D3E3\nai-tools-chown: FATAL: project-permissions.lib.sh did not load -- no ACL reading to decide from\n' >&2
    exit 3
fi

# Protected-paths backstop (safe-paths.lib.sh): refuse to act on a system directory even when the allowlist includes it.
# See safe-paths.rule.md.
readonly SAFE_PATHS_LIB="/usr/local/lib/ai-tools/safe-paths.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/safe-paths.lib.sh
source "${SAFE_PATHS_LIB}"

# Shared config library (conf.lib.sh), whose ai_tools_conf__is_path_excluded matches the path against the registry's
# exclusions. REQUIRED like safe-paths.lib.sh: the bare source under `set -e` aborts if it is missing, ahead of any
# match. Include-guarded, so it is a no-op once operator.lib.sh has loaded it.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/conf.lib.sh
source /usr/local/lib/ai-tools/conf.lib.sh

# Shared yes/no prompt (ai_tools_msg__confirm; see msg.lib.sh). REQUIRED like safe-paths.lib.sh: the bare source
# under `set -e` aborts if it is missing -- a valid install ships it, so there is no fallback. Include-guarded, so this
# is a no-op when safe-paths.lib.sh already loaded it.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/msg.lib.sh
source /usr/local/lib/ai-tools/msg.lib.sh
# Fixed 80-column frame for any box this helper renders, aligned with the CLI's.
export AI_TOOLS_MSG_FULLWIDTH=1

# _notify_secret: emit a one-line NOTICE that a secret-named file was written and ai-tools' read access revoked,
# to stderr (the PostToolUse hook hands it to the session as context) and -- at WARNING level -- to journald +
# the root-owned chown.log. log.lib.sh wraps each sink in `|| true`, so a sink that cannot be written never blocks
# the NOTICE.
# args:  path  old_owner  new_owner  old_mode  new_mode
_notify_secret() {
    local path="$1" old_owner="$2" new_owner="$3" old_mode="$4" new_mode="$5"
    path="$(ai_tools_log__sanitize "${path}")"   # agent-named path -> stderr + log: safe display
    # The NOTICE is written once, here, where its code labels it; the log records the same text (warn leaves it
    # in _warn_text) without the component prefix the emitter adds.
    warn MSG-A6D8 "NOTICE: secret-named file written by agent considered breached, rotate the secret: ${path} (ai-tools read access revoked; owner ${old_owner} -> ${new_owner}, mode ${old_mode} -> ${new_mode})"
    ai_tools_log__coded warning "${_warn_code}" "${_warn_text}" \
        "AI_TOOLS_PATH=${path}" "AI_TOOLS_RESULT=ok"
}

# Resolve to canonical path to block symlink traversal
canonical="$(realpath -e "${TARGET}" 2>/dev/null)" || exit 0

# Defense in depth: never act on a protected system directory, even if the allowlist (mis)includes it. Fail-closed
# before any ownership change.
ai_tools_safe_paths__assert_safe_target "${canonical}" "ownership handback" || exit 3

# Resolve the operator that owns this path (operator.lib.sh); no owner -> leave it untouched. The two owners
# the branches choose between: OWNER is the shared group an ordinary file returns to, SECRET_OWNER the operator's own
# private group a quarantined secret goes to. What each one grants and what it deliberately leaves the agent is
# in secret-handling.rule.md.
ai_tools_operator__resolve_owner "${canonical}" || exit 0
readonly OWNER="${PROJECTS_USER}:@SANDBOX_GROUP@"
readonly SECRET_OWNER="${PROJECTS_USER}:${PROJECTS_GROUP}"
# The identities the calculation passes over on a directory's ACL: the operator, the sandbox account and its group,
# and the operators group under the clone area. An id that does not resolve is the empty string, which the calculation
# refuses, so the directory keeps its mask.
SANDBOX_UID="$(id -u "@SANDBOX_USER@" 2>/dev/null)" || SANDBOX_UID=""
SANDBOX_GID="$(getent group "@SANDBOX_GROUP@" 2>/dev/null | cut -d: -f3)" || SANDBOX_GID=""
OPERATORS_GROUP_ID=""
ai_tools_project_permissions__read_operators_group_id OPERATORS_GROUP_ID || true
readonly SANDBOX_UID SANDBOX_GID OPERATORS_GROUP_ID

# This run acts for one operator, so that operator rides as per-run log context (logging.rule.md). The project joins it
# once a path matches an allowlist entry.
AI_TOOLS_LOG_OPERATOR="${PROJECTS_USER}"

# Classify the canonical path against the shared secret-name set, which the library reads from the operator's own config
# (secret-handling.rule.md covers the set, the load order and what each loader outcome does): a secret-named path no '!'
# line exempts. Read after the resolve that names the file; a file the loader refuses refuses the handback, so the path
# stays sandbox-owned, and so does a match the library could not make. A match sets is_secret, which selects
# the quarantine branch and the NOTICE further down.
ai_tools_secret_patterns__load \
    || die "the operator's secret-patterns file is refused, as the line above states -- ${canonical} stays sandbox-owned until it is fixed"
is_secret=false
secret_rc=0
ai_tools_secret_patterns__is_secret_path "${canonical}" || secret_rc=$?
case "${secret_rc}" in
    0) is_secret=true ;;
    1) ;;
    *) die "the secret match failed (status ${secret_rc}) -- ${canonical} stays sandbox-owned until the config library is reinstalled" ;;
esac

# The registry as the owner resolution read it (ai_tools_operator__resolve_owner), so the match and the owner rest
# on one read. The arrays are copied and the published names are not counted or handed to the matcher:
# an operator.lib.sh that does not publish them, which an install leaves beside this helper for a moment, copies as two
# empty arrays, where a count of an unset name would end the helper under `set -u`. The path is then under no allowed
# directory.
declare -a allowed_directories=("${AI_TOOLS_OPERATOR__RESOLVED_ALLOWED_DIRECTORIES[@]}")
# shellcheck disable=SC2034  # read through its name by the conf.lib.sh matcher
declare -a exclusion_patterns=("${AI_TOOLS_OPERATOR__RESOLVED_EXCLUSION_PATTERNS[@]}")

# Exclusions are checked first and override allows (ai_tools_conf__is_path_excluded, conf.lib.sh). A match the library
# could not make (a status other than 0 or 1, MSG-V9S2 on stderr) refuses the path: read as "not excluded" it would hand
# back a path an exclusion covers.
excluded_rc=0
ai_tools_conf__is_path_excluded "${canonical}" exclusion_patterns || excluded_rc=$?
(( excluded_rc != 0 )) || exit 0   # excluded -- leave ownership intact
(( excluded_rc == 1 )) || die "exclusion match failed -- ${canonical} stays as it is until the config library is reinstalled"

# Check if target falls under any allowed directory
if [[ "${#allowed_directories[@]}" -gt 0 ]]; then
    for dir in "${allowed_directories[@]}"; do
        if [[ "${canonical}" == "${dir}" || "${canonical}" == "${dir}/"* ]]; then
            AI_TOOLS_LOG_PROJECT="${dir}"

            # lstat (the GNU stat default), so a symlink is seen as itself and refused along with the devices. A regular
            # file must have nlink 1: a freshly written file has one link, and a hardlink could point at a sensitive
            # file outside the tree. A directory legitimately has nlink >= 2 (its own '.' plus each child's '..'),
            # so that guard is for files.
            read -r expect_ident nlink ftype \
                < <(LC_ALL=C stat -c '%d:%i %h %F' "${canonical}" 2>/dev/null) || exit 0
            is_dir=false
            case "${ftype}" in
                "regular file"|"regular empty file") [[ "${nlink}" -eq 1 ]] || exit 0 ;;
                "directory")                         is_dir=true ;;
                *)                                   exit 0 ;;
            esac
            # A directory is the agent's own workspace rather than a secret to revoke: taking away access to a dir it
            # must keep writing into would break it.
            ${is_dir} && is_secret=false

            current_owner="$(stat -c '%U:%G' "${canonical}" 2>/dev/null)" || exit 0
            current_mode="$( stat -c '%a'    "${canonical}" 2>/dev/null)" || exit 0

            # The agent-written guard: act only on a path currently ai-tools-owned. What that ownership signals
            # and what an unowned path is spared are in ownership-and-hooks.rule.md. These reads go through the path
            # string, a separate lookup from the identity read (expect_ident), so a rename exchange can answer each
            # from a different inode. They select the plan and the prompt only: the apply block re-reads the owner
            # and mode from the pinned descriptor and refuses unless both still match.
            [[ "${current_owner%%:*}" == "@SANDBOX_USER@" ]] || exit 0

            # Three targets, in this order: a directory, a secret-named file, then an ordinary file split
            # on OWNER-execute -- the only exec bit git records. What each target hands back and why is
            # in ownership-and-hooks.rule.md (directories and ordinary files) and secret-handling.rule.md (secrets);
            # new_mode mirrors each chmod arithmetically for the report.
            if ${is_dir}; then
                target_owner="${OWNER}"
                chmod_arg="g+rwx,o="
                new_mode="$(printf '%o' "$(( (8#${current_mode} | 070) & ~7 ))")"
                kept_mode="$(printf '%o' "$(( 8#${current_mode} & ~7 ))")"
            elif ${is_secret}; then
                target_owner="${SECRET_OWNER}"
                chmod_arg="600"
                new_mode="600"
            elif (( ( 8#${current_mode} >> 6 ) & 1 )); then
                target_owner="${OWNER}"        # owner executes -> genuine script, keep group r-x
                chmod_arg="o="
                new_mode="$(printf '%o' "$(( 8#${current_mode} & ~7 ))")"
            else
                target_owner="${OWNER}"        # data file -> also drop the stray group/mask execute
                chmod_arg="g-x,o="
                new_mode="$(printf '%o' "$(( 8#${current_mode} & ~7 & ~010 ))")"
            fi
            if [[ "${new_mode}" != "${current_mode}" ]]; then
                perm_info="  perms:  ${current_mode} -> ${new_mode}"
            else
                perm_info="  perms:  ${current_mode} (unchanged)"
            fi
            # The mask decision reads the pinned inode, after this preview, so a directory's line says what it rests on.
            if ${is_dir} && [[ "${new_mode}" != "${kept_mode}" ]]; then
                perm_info+=", or ${kept_mode} if another account's ACL entry would gain a permission or the ACL cannot be verified"
            fi
            if ${is_secret}; then
                perm_info+="  [ai-tools access removed]"
            fi

            # Interactive invocation (terminal available): show changes and confirm. Non-interactive (hook context,
            # stdin is a pipe): apply silently -- the allowlist is the user's standing authorisation. `--yes` skips
            # the prompt for a batch caller that already confirmed the whole set.
            if ! ${ASSUME_YES} \
                    && { [[ -t 0 ]] || { [[ -c /dev/tty ]] && { : < /dev/tty; } 2>/dev/null; }; }; then
                {
                    printf '\nchown: %s\n' "$(ai_tools_log__sanitize "${canonical}")"
                    printf '  owner:  %s -> %s\n' "${current_owner}" "${target_owner}"
                    printf '%s\n' "${perm_info}"
                } > /dev/tty
                ai_tools_msg__confirm "Apply?" y || exit 0
            fi

            # TOCTOU-safe apply. Every check so far ran against the path *string*, but ai-tools owns the project
            # directory and can unlink and recreate this path -- as a symlink, a hardlink, or a different file -- at any
            # instant. chmod has no `--no-dereference`, so a symlink swapped in before it would let root chmod
            # an arbitrary file (e.g. /etc/shadow).
            #
            # Pin the inode with an open fd and act through /proc/self/fd: a held fd cannot be redirected by a later
            # path swap. open() does follow a symlink swapped in just before it, so after opening we re-verify the fd
            # resolves to the SAME inode already validated, still a regular file, still link count 1. Any mismatch means
            # a race -- bail. NB: brace-group the redirection. A bare `exec {fd}< file 2>/dev/null` applies 2>/dev/null
            # to the SHELL permanently (exec with no command), which would swallow the secret-file NOTICE emitted
            # on stderr. The group scopes 2>/dev/null to just the open; fd2 is restored after.
            #
            # Every check so far passed, so an open that fails here is the kernel refusing root, or a path removed since
            # the checks; either way it is not handed back, and exit 4 lets the daemon answer ERR and the sweep count it
            # so. It is silent, since the daemon relays every stderr line into the journal and a tree moved in whole
            # would write one line per file.
            { exec {fd}< "${canonical}"; } 2>/dev/null || exit 4
            # One stat of the pinned inode supplies every fact the decision rests on. The type goes last because `%F`
            # can span several words ("regular empty file"), which `read` gathers into its final variable.
            read -r got_ident got_nlink got_owner got_mode got_ftype \
                < <(LC_ALL=C stat -L -c '%d:%i %h %U:%G %a %F' "/proc/self/fd/${fd}" 2>/dev/null) \
                || { exec {fd}<&-; exit 0; }
            case "${got_ftype}" in
                "regular file"|"regular empty file") ${is_dir} && { exec {fd}<&-; exit 0; } ;;
                "directory")                         ${is_dir} || { exec {fd}<&-; exit 0; } ;;
                *)                                   exec {fd}<&-; exit 0 ;;
            esac
            # Inode must match the one validated pre-open (catches a path swap); for a regular file, link count must
            # still be 1 (dirs are exempt). The owner and mode must equal the path-string reads the plan was built
            # from: a mismatch means those reads came from another inode, and the pinned one is not known to be
            # agent-written.
            if [[ "${got_ident}" != "${expect_ident}" ]] \
               || [[ "${got_owner}" != "${current_owner}" || "${got_mode}" != "${current_mode}" ]] \
               || { ! ${is_dir} && [[ "${got_nlink}" -ne 1 ]]; }; then
                exec {fd}<&-
                exit 0
            fi
            # The pinned inode must also be the one at the canonical path (ai_tools_safe_paths__is_pinned_fd_at_path,
            # safe-paths.lib.sh).
            ai_tools_safe_paths__is_pinned_fd_at_path "${fd}" "${canonical}" || { exec {fd}<&-; exit 0; }
            # A directory's `g+rwx` raises its mask to rwx, which gives a named entry the bits rwx adds. The pinned
            # inode's ACL is read against a proposed access mask of rwx and no default
            # (ai_tools_project_permissions__find_entry_gaining_permissions); where an entry would gain a bit,
            # or the ACL did not read, the directory is handed back with its mask as it is, its bits for other accounts
            # removed. The owner and the group change as on every directory, which puts it in the sandbox group ahead
            # of the mode write, so the owning group's entry is the sandbox group's.
            mask_kept=false kept_entry="" entry_search_status=0 exempt_operators_group_id="" acl_text=""
            if ${is_dir}; then
                ai_tools_project_permissions__get_exempt_group_id exempt_operators_group_id "${canonical}" \
                    "${OPERATORS_GROUP_ID}"
                if ! acl_text="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "/proc/self/fd/${fd}" \
                        2>/dev/null)" || [[ -z "${acl_text}" ]]; then
                    entry_search_status=2
                else
                    ai_tools_project_permissions__find_entry_gaining_permissions kept_entry "${acl_text}" rwx "" \
                        "${PROJECTS_UID}" "${SANDBOX_UID}" "${SANDBOX_GID}" "${exempt_operators_group_id}" \
                        || entry_search_status=$?
                fi
                if (( entry_search_status != 1 )); then
                    mask_kept=true chmod_arg="o=" new_mode="${kept_mode}"
                fi
            fi
            # chown/chmod follow the /proc magic symlink to the pinned inode, so both act on the descriptor those checks
            # validated rather than on the name. The result is read back from the same descriptor, so a write
            # that did not take is reported as one, apart from a kept mask. The permission bits are compared: root's
            # chown clears a setuid or setgid bit on an executable file, which the plan's mode does not model.
            write_failure="" ended="" ended_owner="" ended_mode=""
            /usr/bin/chown -- "${target_owner}" "/proc/self/fd/${fd}" 2>/dev/null || write_failure="the owner change"
            if [[ -z "${write_failure}" ]]; then
                /usr/bin/chmod -- "${chmod_arg}" "/proc/self/fd/${fd}" 2>/dev/null || write_failure="the mode change"
            fi
            ended="$(stat -L -c '%U:%G %a' "/proc/self/fd/${fd}" 2>/dev/null)" || ended=""
            ended_owner="${ended% *}" ended_mode="${ended##* }"
            ended_differs=false
            if [[ "${ended_owner}" != "${target_owner}" || ! "${ended_mode}" =~ ^[0-7]+$ ]] \
                    || (( (8#${ended_mode} & 0777) != (8#${new_mode} & 0777) )); then
                ended_differs=true
            fi
            if [[ -n "${write_failure}" ]] || ${ended_differs}; then
                exec {fd}<&-
                shown="$(ai_tools_log__sanitize "${canonical}")"
                if [[ -z "${ended}" ]]; then
                    failure_detail="${write_failure:-the change ran}${write_failure:+ failed}, and its owner and mode could not be read after it"
                elif [[ -n "${write_failure}" ]]; then
                    failure_detail="${write_failure} failed; current owner and mode: ${ended}"
                else
                    failure_detail="expected ${target_owner} ${new_mode}, found ${ended}"
                fi
                warn MSG-R6F8 "could not complete handback of ${shown} -- ${failure_detail}"
                ai_tools_log__coded error "${_warn_code}" "${_warn_text}" \
                    "AI_TOOLS_PATH=${canonical}" "AI_TOOLS_RESULT=failed"
                exit 1
            fi
            # A quarantined secret is owner-only now, so strip the residue the mode only masks: a file born in a claimed
            # tree carries the project's inherited group ACL entry, and the chmod leaves it in place, masked
            # (owner-only.lib.sh). Ordinary files keep theirs -- the agent is meant to go on co-writing those. Every
            # value handed to the strip is read from the PINNED inode, ${got_ftype} included: the strip acts
            # through that descriptor, so what describes it comes from it. The pre-open ${ftype} is a second read
            # of a path that may since have been swapped, which the pinned-fd type check keeps equal to this one.
            if ${is_secret} \
                    && read -r sec_grp sec_mode \
                        < <(stat -L -c '%G %a' "/proc/self/fd/${fd}" 2>/dev/null); then
                ai_tools_owner_only__strip_sandbox_residue "${fd}" "${got_ftype}" "${sec_grp}" "${sec_mode}" \
                    "${PROJECTS_GROUP}" || true
            fi
            # Record the privileged mutation. A secret is the alarming case (WARNING, via _notify_secret); an ordinary
            # file or directory handback is routine bookkeeping (INFO). Both name the path, owner change and mode
            # change.
            if ${is_secret}; then
                _notify_secret "${canonical}" "${current_owner}" "${target_owner}" \
                    "${current_mode}" "${new_mode}"
            elif ${mask_kept}; then
                # A kept mask is a handback that completed: the path is the operator's. Each line reports
                # what the helper read, what it changed and why, and does not state what access the agent has
                # afterwards: the mask is a ceiling, and widening it is the operator's decision over every entry it
                # covers. Where the ACL did not read, the group bits are what the helper knows, since
                # whether the directory has a mask is not known.
                shown="$(ai_tools_log__sanitize "${canonical}")" kept_bits="" mode_change="${current_mode} -> ${ended_mode}"
                [[ "${current_mode}" != "${ended_mode}" ]] || mode_change="${ended_mode}"
                for mask_bit in 4:r 2:w 1:x; do
                    if (( (8#${ended_mode} >> 3) & ${mask_bit%%:*} )); then kept_bits+="${mask_bit#*:}"; else kept_bits+=-; fi
                done
                if (( entry_search_status == 0 )); then
                    warn MSG-H4R4 "handed back ${shown} with its ACL mask kept at ${kept_bits}, mode ${mode_change} -- raising the mask to rwx would give ${kept_entry} additional permissions; review all ACL entries before widening the mask"
                else
                    warn MSG-Z4H5 "handed back ${shown} with its group bits kept at ${kept_bits}, mode ${mode_change} -- could not verify its ACL"
                fi
                ai_tools_log__coded warning "${_warn_code}" "${_warn_text}" \
                    "AI_TOOLS_PATH=${canonical}" "AI_TOOLS_RESULT=ok"
            else
                ${is_dir} && _kind="directory" || _kind="file"
                ai_tools_log__structured info \
                    "handed back ${_kind} ${canonical} (owner ${current_owner} -> ${target_owner}, mode ${current_mode} -> ${ended_mode})" \
                    "AI_TOOLS_PATH=${canonical}" "AI_TOOLS_RESULT=ok"
            fi
            exec {fd}<&-
            exit 0
        fi
    done
fi

# Under none of the published directories
exit 1
