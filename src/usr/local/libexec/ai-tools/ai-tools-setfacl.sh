#!/usr/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/libexec/ai-tools/ai-tools-setfacl
# Applies the per-project POSIX ACL that lets the owning operator and the sandbox agent co-write an approved tree
# whatever either party's umask: an access + inherited-default ACL granting the @SANDBOX_GROUP@ group (the agent's
# access to operator-written files) and the resolved operator (the operator's access to agent-written files) rwx,
# under a mask copying the owner's permissions, so each path gives them what its owner has, others denied, built
# by project-permissions.lib.sh, the specification the claim's verifier reads too. Under `--with-git` a second pass
# normalizes `.git` the same way -- group, setgid on its directories and the same ACL -- so the operator's commits stay
# agent-readable.
#
# The walk skips secret-named, '!'-excluded, skip-list and foreign-owned paths and the project's `.git` (whatever
# the skip list holds; the `--with-git` pass is its one route), and never grants an owner-only path (0600/0700;
# `_safe_setfacl` returns 2 on ai_tools_owner_only__is_owner_only): it strips the sandbox residue such a path carries
# instead, and a skipped directory takes its subtree with it, no grant inside being reachable through it. What the seal
# is, what the strip removes and why `setfacl -m` on a sealed path would grant are owner-only.lib.sh's. A path whose ACL
# holds an entry for another account or group that the mask this walk writes would bring into effect, or whose ACL
# did not read, is left as it is but for its bits for other accounts, which come off; a directory takes its subtree
# with it, and a project root left so takes the `--with-git` pass with it and exits 4 for an entry and 5 for an ACL
# that did not read (ownership-and-hooks.rule.md, ref-section-y9z4). Every skip is counted and reported: on the project
# ROOT it means the sandbox account has no way into the tree, and under `--with-git` it means the history the operator
# asked to share was not shared.
#
# Under `--remove-other-bits` the walk makes the same reading on every path it reaches and writes one thing: it takes
# the permissions for others (o=) off each path it leaves for another account's entry or for an ACL that did not read.
# It does not write a group, a setgid bit, an entry or a mask, and it does not strip an owner-only path's residue.
# The claim runs it on a re-claim that does not run the grant walk. It prints `removed <count>` on stdout, the paths
# whose permissions for others it took off, and the log names what became of them on each path it leaves.
#
# A path takes a mask or an entry in the sandbox group alone: the walk reads the group from the inode it pinned
# and regroups a path in another group first, and a regroup that did not take ends that path's writes, so the guarantee
# does not rest on ai-tools-setgid having run.
#
# A walk that could not write a path finishes and exits 1, in each mode and in the `--with-git` pass: a path whose pin
# failed for a reason other than its absence, or whose regroup, ACL write, removal of its permissions for others
# or strip of its sandbox residue did not take, does not take a later write, is counted once and takes a log line naming
# the step, and the count closes the run under a coded warning of its own. The strip's own removals each narrow, so each
# is tried whatever another did, and the strip counts as one write. A path gone since the listing is not counted.
# A listing find did not complete is the same exit under its own code. On a filesystem without ACL support every grant
# fails, so each path the walk would grant is counted; setfacl can change mode bits there ahead of its failure,
# which the walk does not undo.
#
# Alongside the ACL, the walk normalizes the primary group of a DRIFTED path -- group-accessible yet not group
# @SANDBOX_GROUP@ (it arrived by rename, inheriting neither the setgid group nor the default ACL) -- so a re-claim's
# drift scan (acl_drift_scan in the CLI) finds the tree settled. Under `--skip-drifted` the main walk leaves a drifted
# path as it is, its group and its ACL both, and reports how many it left: the claim passes it on a re-claim whose group
# repair the operator declined, since the walk also runs for the steps the operator accepted.
#
# Runs as root via sudo under `atr projects claim`; CAP_FOWNER lets it ACL files the operator does not own. Installed
# 750 root:root. Its domain rule is cli.rule.md.

set -euo pipefail

# The interpreter line and this PATH are the start every root helper shares (cli.rule.md, ref-section-g7c8).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Every refusal and every disclosure this helper prints goes through warn, so the component prefix is stated once here
# instead of at each site. A leading message code (msg.lib.sh states the form) is printed on its own line ahead
# of the message, the shape tests/lib/harness.sh's assert_msg reads. Matched inline, since this helper reports
# before msg.lib.sh is loaded. Each refusal exits at its own site: this helper's statuses are 2 (usage), 3 (an unusable
# library, a protected root, or a root overlapping an operator's configuration), 4 and 5 (a project root the walk left
# for an entry, and for an ACL that did not read, in either mode and ahead of 1), 1 (a walk that could not write a path,
# a listing that did not complete, a match the libraries could not make, and no setfacl on the host) and 0 (a completed
# walk, and a target it declines silently), so there is no one status for a die() to carry. The printed text is left
# in _warn_text, and the code it printed in _warn_code, for a site that also records the situation through log.lib.sh:
# the log call passes the variable, so the code literal stays at the emit call the reference index reads as its
# definition (messaging.rule.md).
_warn_text="" _warn_code=""
warn() {
    local IFS=' ' code=""
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then code="$1"; shift; printf '%s\n' "${code}" >&2; fi
    _warn_text="$*" _warn_code="${code}"
    printf 'ai-tools-setfacl: %s\n' "${_warn_text}" >&2
}

# Args: an optional --with-git flag (anywhere) enables the one-shot .git normalization pass, an optional
# --skip-drifted leaves drifted paths out of the main walk, and --remove-other-bits, which takes neither, makes the walk
# the removal alone; the remaining argument is the absolute project path.
WITH_GIT=false
SKIP_DRIFTED=false
REMOVE_OTHER_BITS=false
TARGET=""
for arg in "$@"; do
    case "${arg}" in
        --with-git) WITH_GIT=true ;;
        --skip-drifted) SKIP_DRIFTED=true ;;
        --remove-other-bits) REMOVE_OTHER_BITS=true ;;
        -*) warn MSG-C3V2 "unknown option: ${arg}"; exit 2 ;;
        *)  if [[ -z "${TARGET}" ]]; then
                TARGET="${arg}"
            else
                warn MSG-J9J3 "too many arguments"; exit 2
            fi ;;
    esac
done
[[ -n "${TARGET}" ]] || {
    printf 'usage: ai-tools-setfacl [--with-git] [--skip-drifted] <absolute-project-path>\n' >&2
    printf '       ai-tools-setfacl --remove-other-bits <absolute-project-path>\n' >&2
    exit 2
}
if ${REMOVE_OTHER_BITS} && { ${WITH_GIT} || ${SKIP_DRIFTED}; }; then
    warn MSG-U8F9 "--remove-other-bits cannot be combined with --with-git or --skip-drifted"; exit 2
fi
readonly TARGET WITH_GIT SKIP_DRIFTED REMOVE_OTHER_BITS

# Operator-identity resolver (operator.lib.sh): resolves the operator that owns the project. A missing lib leaves
# ai_tools_operator__resolve_owner a fail-closed stub, so the tree is left untouched.
readonly OPERATOR_LIB="/usr/local/lib/ai-tools/operator.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/operator.lib.sh
source "${OPERATOR_LIB}" 2>/dev/null || ai_tools_operator__resolve_owner() { return 1; }
readonly GROUP="@SANDBOX_GROUP@"
# The ACL a claim grants (project-permissions.lib.sh), shared with the claim's verifier so the two cannot disagree
# about which entries a repaired path carries, and the reading of another account's entry the claim's scan decides
# from too. Required: without it the helper has no specification to apply and cannot tell a path it leaves.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/project-permissions.lib.sh
source /usr/local/lib/ai-tools/project-permissions.lib.sh 2>/dev/null || true
if ! declare -F ai_tools_project_permissions__build_acl_specification >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__find_entry_gaining_permissions >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__get_exempt_group_id >/dev/null 2>&1 \
        || ! declare -F ai_tools_project_permissions__read_operators_group_id >/dev/null 2>&1; then
    warn MSG-D3E3 "FATAL: project-permissions.lib.sh did not load -- no ACL specification to apply"
    exit 3
fi
# Two identities may legitimately hold a project tree's files: the resolved operator and the sandbox account. A file
# belonging to a third party (root, another developer) is left untouched -- claim must not pull a foreign file
# into the agent's group, even one the operator placed in the tree -- and COUNTED, so a walk that skipped every path is
# reported rather than silent; the project root hitting the guard is called out on its own, since it means the claim
# granted no access at all. Matched by numeric UID; PROJECTS_UID is the resolved operator (set by the owner resolution).
SANDBOX_UID="$(id -u "@SANDBOX_USER@" 2>/dev/null || echo -1)"
readonly SANDBOX_UID
# The sandbox group by number, the form the ACL reading compares a group entry in. A group that does not resolve leaves
# -1, which the reading refuses, so every path is left as one whose ACL did not read.
_AI_TOOLS_SETFACL__SANDBOX_GID="$(getent group "@SANDBOX_GROUP@" 2>/dev/null | cut -d: -f3)" || _AI_TOOLS_SETFACL__SANDBOX_GID=""
[[ "${_AI_TOOLS_SETFACL__SANDBOX_GID}" =~ ^[0-9]+$ ]] || _AI_TOOLS_SETFACL__SANDBOX_GID=-1
readonly _AI_TOOLS_SETFACL__SANDBOX_GID
# The operators group by number, whose entries the calculation passes over on a path under the clone area
# (ai_tools_project_permissions__get_exempt_group_id). A group that does not resolve leaves it empty,
# and the calculation then counts those entries on every path, so more paths are left.
_AI_TOOLS_SETFACL__OPERATORS_GROUP_ID=""
ai_tools_project_permissions__read_operators_group_id _AI_TOOLS_SETFACL__OPERATORS_GROUP_ID || true
readonly _AI_TOOLS_SETFACL__OPERATORS_GROUP_ID

# Shared leveled logger: journald (always) + the root-only file /var/log/ai-tools/setfacl.log. Best-effort -- a no-op
# fallback keeps the helper working if the lib is missing.
AI_TOOLS_LOG_TAG="ai-tools-setfacl"
AI_TOOLS_LOG_FILE="setfacl.log"
readonly LOG_LIB="/usr/local/lib/ai-tools/log.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/log.lib.sh
if ! source "${LOG_LIB}" 2>/dev/null; then
    ai_tools_log__write() { :; }; ai_tools_log__debug() { :; }; ai_tools_log__info() { :; }
    ai_tools_log__warn() { :; }; ai_tools_log__error() { :; }
    ai_tools_log__structured() { :; }; ai_tools_log__coded() { :; }
fi

# Directory-skip selector from the shared library (single source of truth, also used by session-hook.sh
# and ai-tools-setgid). A missing lib (broken install) leaves a stub that descends everywhere -- a slower but correct
# walk.
readonly SKIP_DIRS_LIB="/usr/local/lib/ai-tools/skip-dirs.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/skip-dirs.lib.sh
source "${SKIP_DIRS_LIB}" 2>/dev/null \
    || ai_tools_skip_dirs__build_find_expression() { AI_TOOLS_SKIP_DIRS__FIND_EXPRESSION=(); return 0; }

# Without setfacl there is no ACL to apply, and the package requires `acl`, so the state is a broken install: the run
# exits 1 in every mode, a step that did not apply, before it reads the tree. A filesystem without ACL support is
# the walk's to report: every grant it attempts there fails and is counted.
command -v setfacl >/dev/null 2>&1 \
    || { warn MSG-V3W8 "setfacl not found. The ACL step could not run for ${TARGET}."
         printf 'Reinstall the acl package and try again.\n' >&2
         ai_tools_log__coded warning "${_warn_code}" "${_warn_text}" "AI_TOOLS_RESULT=failed"
         exit 1; }

# Which paths the operator sealed, and what may be stripped from one (owner-only.lib.sh, the reference for both).
# Required and fail-closed like safe-paths.lib.sh: an unusable library must not leave this walk unable to recognize
# a sealed path.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/owner-only.lib.sh
source /usr/local/lib/ai-tools/owner-only.lib.sh
if ! declare -F ai_tools_owner_only__is_owner_only >/dev/null 2>&1 \
        || ! declare -F ai_tools_owner_only__strip_sandbox_residue >/dev/null 2>&1; then
    # One library, one defect, one remedy, so the three helpers that make this check share one code (messaging.rule.md's
    # twin rule): it is DEFINED here and cited from a printf format string in ai-tools-setgid and ai-tools-lockdown.
    warn MSG-G4P4 "FATAL: owner-only.lib.sh defines no owner-only guard"
    exit 3
fi

# Protected-paths backstop (safe-paths.lib.sh): refuse to act on a system directory even when the allowlist includes it.
# See safe-paths.rule.md.
readonly SAFE_PATHS_LIB="/usr/local/lib/ai-tools/safe-paths.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/safe-paths.lib.sh
source "${SAFE_PATHS_LIB}"

# Canonicalise the argument; block symlink traversal of the path itself.
canonical="$(realpath -e "${TARGET}" 2>/dev/null)" || exit 0
[[ -d "${canonical}" ]] || exit 0
# Refuse the whole pass if the project root is a protected system directory.
ai_tools_safe_paths__assert_safe_target "${canonical}" "ACL grant" || exit 3
# Refuse the whole pass if the root overlaps an enrolled operator's ~/.config/ai-tools, or that reading is not known,
# read as root (safe-paths.rule.md, ref-section-u8s7).
ai_tools_safe_paths__assert_outside_operator_config "${canonical}" "ACL grant" || exit 3

# Resolve the operator that owns this project (operator.lib.sh); no owner -> exit without acting. The guard then acts
# only on paths the resolved operator or the sandbox account hold.
ai_tools_operator__resolve_owner "${canonical}" || exit 0
readonly ALLOWLIST="${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}" PROJECTS_UID

# Shared config grammar (ai_tools_conf__parse_path_entry; see conf.lib.sh), the ONE parser the allowlist is read with --
# end-of-line comments, and quotes for a path carrying a space or a literal '#'. REQUIRED like safe-paths.lib.sh:
# the bare source under `set -e` aborts when it is missing. A bare filter in its place reads a commented exclusion
# as a pattern no path matches, and would grant the agent an ACL on a subtree the operator excluded and the launch
# wrapper refuses. Include-guarded. Loaded ahead of the secret-name matcher, whose loader reads a '!' line with it.
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/conf.lib.sh
source /usr/local/lib/ai-tools/conf.lib.sh

# Secret-name matcher (defense in depth): the walk skips every path whose basename matches the secret patterns
# and that no '!' line in the operator's secret-patterns exempts (_ai_tools_setfacl__is_secret_path), so a private file
# such as .env is not re-exposed to the agent group even if the operator forgot to '!'-exclude it. Loaded
# after the owner resolve, which names the operator's file (ai_tools_secret_patterns__load states what an earlier load
# reads). Fail-closed: a walk with no matcher would grant the agent's group every path the operator named, so a library
# that does not load and a present file the loader cannot read each refuse before the first grant
# (secret-handling.rule.md).
readonly SECRET_PATTERNS_LIB="/usr/local/lib/ai-tools/secret-patterns.lib.sh"
# shellcheck source=SCRIPTDIR/../../lib/ai-tools/secret-patterns.lib.sh
if ! source "${SECRET_PATTERNS_LIB}" 2>/dev/null || ! declare -F ai_tools_secret_patterns__load >/dev/null 2>&1; then
    warn MSG-Q6N6 "cannot load ${SECRET_PATTERNS_LIB}, which decides which paths are secrets -- no ACL was granted under ${canonical}; reinstall the ai-tools package"
    exit 3
fi
if ! ai_tools_secret_patterns__load; then
    warn "the operator's secret-patterns file is refused, as the line above states, so no ACL was granted under ${canonical}"
    exit 3
fi
# _ai_tools_setfacl__is_secret_path <abs-path>: 0 for a secret-named path no '!' line exempts
# (ai_tools_secret_patterns__is_secret_path), 1 otherwise. A match the library could not make ends the run with exit 1
# before the path is granted: read as "not secret" it would grant the agent's group a secret-named path.
_ai_tools_setfacl__is_secret_path() {
    local -i secret_rc=0
    ai_tools_secret_patterns__is_secret_path "$1" || secret_rc=$?
    (( secret_rc <= 1 )) || { warn "the secret match failed (status ${secret_rc}) for $1 -- the walk stopped; reinstall ai-tools-base"; exit 1; }
    return "${secret_rc}"
}

# This run grants one project for one operator, so the operator and the project ride as per-run log context
# (logging.rule.md).
AI_TOOLS_LOG_OPERATOR="${PROJECTS_USER}"
AI_TOOLS_LOG_PROJECT="${canonical}"

ACL_SPEC=""
if ! ai_tools_project_permissions__build_acl_specification ACL_SPEC "${PROJECTS_USER}" "${GROUP}"; then
    warn MSG-F3U3 "FATAL: project-permissions.lib.sh built no ACL specification for ${PROJECTS_USER}"
    exit 3
fi
readonly ACL_SPEC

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
#   before the path is granted: read as "not excluded" it would act on a path an exclusion covers.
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

# _safe_setfacl <path>: apply the ACL to <path>, TOCTOU-safe. The agent is a group- writer on project dirs and could
# swap an entry for a symlink between the find that enumerates it and the setfacl that acts on it; setfacl would then
# follow the symlink and ACL an arbitrary target (e.g. /etc) as root. Pin the inode with an open fd and operate
# through /proc/self/fd, re-checking it is still the same inode, at <path> (ai_tools_safe_paths__is_pinned_fd_at_path,
# safe-paths.lib.sh). Directories get the access AND default ACL; regular files the access ACL only. Mirrors
# ai-tools-setgid's pinned-fd apply. Returns 0 on apply; 9 for a path gone at the pin, a confirmed absence
# (ai_tools_safe_paths__is_path_absent); and 1 for a pin that failed for any other reason and for a write
# that did not take, with the operation in _AI_TOOLS_SETFACL__FAILED_OPERATION. A write that did not take ends the call,
# so after a failed regroup the path does not take a mask, an entry or a default ACL. Under `gitfile` (the project's
# `.git` entry, which the main walk hands over by name) the pinned object takes the ACL only as a regular file,
# the pointer a worktree or a submodule carries, and returns 5 as anything else: a `.git` directory is the `--with-git`
# pass's. The type is read from the pinned inode, so a `.git` swapped between a file and a directory cannot have
# the directory treated as the pointer. Returns 2 for an owner-only path, with _AI_TOOLS_SETFACL__STRIP_FAILED true
# where a removal of its sandbox residue did not take. Returns 6 for a path left for another account's entry,
# with the entry in _AI_TOOLS_SETFACL__LEFT_ENTRY, and 7 for one whose ACL did not read; either way
# _AI_TOOLS_SETFACL__OTHER_BITS_KEPT says whether the bits for other accounts stayed on it after a removal
# that did not take, and _AI_TOOLS_SETFACL__OTHER_BITS_REMOVED whether this call took them off.
# Under `--remove-other-bits` an owner-only path keeps its residue, and a path the reading does not leave returns 8
# without a write.
_AI_TOOLS_SETFACL__LEFT_ENTRY="" _AI_TOOLS_SETFACL__OTHER_BITS_KEPT=false _AI_TOOLS_SETFACL__OTHER_BITS_REMOVED=false
_AI_TOOLS_SETFACL__FAILED_OPERATION="" _AI_TOOLS_SETFACL__STRIP_FAILED=false
_safe_setfacl() {
    local path="$1" normalize="${2:-}" expect_ident fd got_ident got_uid got_grp got_mode got_ftype
    _AI_TOOLS_SETFACL__FAILED_OPERATION="the pin" _AI_TOOLS_SETFACL__STRIP_FAILED=false
    expect_ident="$(stat -c '%d:%i' "${path}" 2>/dev/null)" \
        || { ai_tools_safe_paths__is_path_absent "${path}" && return 9; return 1; }
    { exec {fd}< "${path}"; } 2>/dev/null || { ai_tools_safe_paths__is_path_absent "${path}" && return 9; return 1; }
    # %u/%G/%a BEFORE %F: %F ("regular empty file") is multi-word and must be the last field. The C locale keeps %F
    # in the words this function compares, since sudo passes the caller's LANG and LC_* through and stat translates
    # the type name.
    read -r got_ident got_uid got_grp got_mode got_ftype \
        < <(LC_ALL=C stat -L -c '%d:%i %u %G %a %F' "/proc/self/fd/${fd}" 2>/dev/null) \
        || { exec {fd}<&-; return 1; }
    if [[ "${got_ident}" != "${expect_ident}" ]]; then
        exec {fd}<&-
        return 1
    fi
    ai_tools_safe_paths__is_pinned_fd_at_path "${fd}" "${path}" \
        || { exec {fd}<&-; ai_tools_safe_paths__is_path_absent "${path}" && return 9; return 1; }
    if [[ "${normalize}" == gitfile && "${got_ftype}" != "regular file" && "${got_ftype}" != "regular empty file" ]]; then
        exec {fd}<&-
        return 5
    fi
    # The listing took directories and regular files alone, so any other type is a pin that does not hold the path it
    # listed, refused ahead of the first write.
    case "${got_ftype}" in
        directory|"regular file"|"regular empty file") ;;
        *) _AI_TOOLS_SETFACL__FAILED_OPERATION="the pin (neither a directory nor a regular file)"
           exec {fd}<&-
           return 1 ;;
    esac
    # Owner guard (checked on the pinned inode, TOCTOU-safe): only the projects user's or the sandbox account's own
    # files are eligible; anything else is left untouched. Returns 3, not 1, so the walk can tell a third-party owner
    # from a stat failure and report it. Without that split, a claim whose every path was foreign-owned closes
    # with the same clean report as one that had no path to grant.
    if [[ "${got_uid}" != "${PROJECTS_UID}" && "${got_uid}" != "${SANDBOX_UID}" ]]; then
        exec {fd}<&-
        return 3
    fi
    # Owner-only guard: the operator sealed this path and the claim honours it. Granting it would be worse than a no-op
    # -- `setfacl -m` RECALCULATES the mask, so the grant on a 0600 file
    # raises its mask from --- to rw- and hands the agent EFFECTIVE read/write while `ls -l` still
    # shows `-rw-------` and only the trailing `+` hints anything changed. Strip the residue the path carries instead
    # (owner-only.lib.sh), and report it: an owner-only .git under `--with-git` is a deliberate no-op the operator has
    # to be told about, not a share that quietly skipped. A removal of the residue that did not take is a write
    # that failed, and the strip names it apart from a path without residue.
    if ai_tools_owner_only__is_owner_only "${got_mode}"; then
        if ! ${REMOVE_OTHER_BITS}; then
            ai_tools_owner_only__strip_sandbox_residue "${fd}" "${got_ftype}" "${got_grp}" "${got_mode}" \
                "${PROJECTS_GROUP:-}" || true
            if (( ${#AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED[@]} )); then
                _AI_TOOLS_SETFACL__STRIP_FAILED=true
                _AI_TOOLS_SETFACL__FAILED_OPERATION="the strip of its sandbox residue (${AI_TOOLS_OWNER_ONLY__RESIDUE_FAILED[*]})"
            fi
        fi
        exec {fd}<&-
        return 2
    fi
    # Another account's entry: the mask this walk writes copies the owner's permissions, and a directory's default mask
    # becomes `rwx`, so a named entry either mask holds back now would take effect with it
    # (ai_tools_project_permissions__find_entry_gaining_permissions). The claim leaves such a path's owner, group, named
    # entries and mask as they are, and one whose ACL did not read as well, and takes its bits for other accounts away
    # through the pinned inode with chmod, which does not recalculate the mask. Read ahead of the drift decision,
    # so a drifted path keeps its group too.
    local acl_text="" entry_search_status=0 path_mask="" default_mask="" exempt_operators_group_id=""
    [[ "${got_ftype}" == directory ]] && default_mask=rwx
    ai_tools_project_permissions__get_exempt_group_id exempt_operators_group_id "${path}" \
        "${_AI_TOOLS_SETFACL__OPERATORS_GROUP_ID}"
    _AI_TOOLS_SETFACL__LEFT_ENTRY="" _AI_TOOLS_SETFACL__OTHER_BITS_KEPT=false _AI_TOOLS_SETFACL__OTHER_BITS_REMOVED=false
    if ! ai_tools_project_permissions__get_owner_permissions path_mask "${got_mode}" \
            || ! acl_text="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "/proc/self/fd/${fd}" \
                2>/dev/null)" || [[ -z "${acl_text}" ]]; then
        entry_search_status=2
    else
        ai_tools_project_permissions__find_entry_gaining_permissions _AI_TOOLS_SETFACL__LEFT_ENTRY "${acl_text}" \
            "${path_mask}" "${default_mask}" "${PROJECTS_UID}" "${SANDBOX_UID}" "${_AI_TOOLS_SETFACL__SANDBOX_GID}" \
            "${exempt_operators_group_id}" || entry_search_status=$?
    fi
    if (( entry_search_status != 1 )); then
        if (( 8#${got_mode} & 07 )); then
            if chmod -- o-rwx "/proc/self/fd/${fd}" 2>/dev/null; then
                _AI_TOOLS_SETFACL__OTHER_BITS_REMOVED=true
            else
                _AI_TOOLS_SETFACL__OTHER_BITS_KEPT=true
                _AI_TOOLS_SETFACL__FAILED_OPERATION="the removal of its permissions for others (chmod o-rwx)"
            fi
        fi
        exec {fd}<&-
        (( entry_search_status == 0 )) && return 6
        return 7
    fi
    if ${REMOVE_OTHER_BITS}; then
        exec {fd}<&-
        return 8
    fi
    # Group ownership (plus setgid on dirs) so future entries inherit group GROUP -- the ownership inheritance
    # ai-tools-setgid gives the work tree's directories. Applied unconditionally under 'normalize' (the .git pass),
    # and on the main walk to a DRIFTED path: group-accessible (any group/other bit) yet not group GROUP -- it arrived
    # by rename, inheriting neither the setgid group nor the default ACL; the same predicate the CLI's acl_drift_scan
    # reports. The chgrp is what settles the drift report: an ACL entry alone grants access but leaves the primary group
    # foreign, so the scan would re-flag the path on every claim. Operates on the pinned fd, TOCTOU-safe like the ACL.
    local fix_group=false
    if [[ "${normalize}" == "normalize" ]]; then
        fix_group=true
    elif [[ "${got_grp}" != "${GROUP}" ]] && (( 8#${got_mode} & 077 )); then
        # Under `--skip-drifted` the operator declined this repair, so the path keeps its group and does not take
        # an entry: an ACL alone would give the agent the access the declined repair was asked about. Returns 4
        # for the walk's count.
        if ${SKIP_DRIFTED}; then
            exec {fd}<&-
            return 4
        fi
        fix_group=true
    fi
    # A regroup that did not take leaves the path in a group whose `group::` entry the mask this call writes next would
    # bring into effect, a reading the calculation makes for the sandbox group alone, so the call ends there.
    if ${fix_group}; then
        _AI_TOOLS_SETFACL__FAILED_OPERATION="chgrp"
        chgrp -- "${GROUP}" "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
        if [[ "${got_ftype}" == directory ]]; then
            _AI_TOOLS_SETFACL__FAILED_OPERATION="chmod g+s"
            chmod -- g+s "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
        fi
    fi
    # The mask is the owner's permissions (ai_tools_project_permissions__get_owner_permissions), written explicitly
    # under `setfacl -n`, so the named entries, `rwx` as on a path created later under the default ACL, give the agent
    # what the owner has: a read-only file stays read-only to it, and the owner's later `chmod g+x` or `g-x` changes its
    # execute. A plain `-m` recalculates the mask to the union of the group-class entries, which a file created
    # under a default ACL inherits with `x` (the clone area's among them). A directory's default set keeps `rwx`,
    # the access a path created inside it inherits under the mask its create mode sets.
    case "${got_ftype}" in
        directory)
            _AI_TOOLS_SETFACL__FAILED_OPERATION="the access ACL"
            setfacl -n -m "${ACL_SPEC},mask::${path_mask}" "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
            _AI_TOOLS_SETFACL__FAILED_OPERATION="the default ACL"
            setfacl -d -m "${ACL_SPEC}" "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
            ;;
        "regular file"|"regular empty file")
            _AI_TOOLS_SETFACL__FAILED_OPERATION="the access ACL"
            setfacl -n -m "${ACL_SPEC},mask::${path_mask}" "/proc/self/fd/${fd}" 2>/dev/null || { exec {fd}<&-; return 1; }
            ;;
        *)  # symlink / fifo / device / socket at the listed name: the listing took directories and files alone, so this
            # is a pin that does not hold the path it listed
            _AI_TOOLS_SETFACL__FAILED_OPERATION="the pin (neither a directory nor a regular file)"
            exec {fd}<&-
            return 1
            ;;
    esac
    exec {fd}<&-
    _AI_TOOLS_SETFACL__FAILED_OPERATION=""
    return 0
}

# _ai_tools_setfacl__report_left_paths <scope> <left-for-an-entry> <left-unread> <kept-for-an-entry> <kept-unread>  --
# warn, and log, how many paths a walk skipped the ACL grant on for a conflicting ACL entry and how many for an ACL
# that did not read, with how many of each kept their permissions for others (o=). <scope> follows the count on each
# line (` under .git` for that pass).
_ai_tools_setfacl__report_left_paths() {
    local scope="$1" kept_note="" paths
    local -i left_entry="$2" left_unread="$3" kept_entry="$4" kept_unread="$5"
    if (( left_entry )); then
        paths="${left_entry} paths"; (( left_entry != 1 )) || paths="1 path"
        kept_note=""
        (( kept_entry == 0 )) \
            || kept_note=" -- could not remove permissions for others (o=) from ${kept_entry} of these paths"
        warn MSG-W9K4 "skipped ACL grants on ${paths}${scope} -- raising the ACL mask would give another account or group additional permissions -- existing agent access may remain${kept_note}"
        ai_tools_log__coded warning "${_warn_code}" \
            "skipped ACL grants on ${paths} under ${canonical}${scope:+/.git} for a conflicting ACL entry${kept_note}"
    fi
    if (( left_unread )); then
        paths="${left_unread} paths"; (( left_unread != 1 )) || paths="1 path"
        kept_note=""
        (( kept_unread == 0 )) \
            || kept_note=" -- could not remove permissions for others (o=) from ${kept_unread} of these paths"
        warn MSG-E5K8 "skipped ACL grants on ${paths}${scope} -- their ACLs could not be verified -- existing agent access may remain${kept_note}"
        ai_tools_log__coded warning "${_warn_code}" \
            "skipped ACL grants on ${paths} under ${canonical}${scope:+/.git} whose ACLs could not be verified${kept_note}"
    fi
}

# _ai_tools_setfacl__record_failed_path <path> -- log that a write on <path> did not take, naming the operation
# _safe_setfacl left in _AI_TOOLS_SETFACL__FAILED_OPERATION. The walk counts the path once, whatever its writes.
_ai_tools_setfacl__record_failed_path() {
    ai_tools_log__structured warning "${_AI_TOOLS_SETFACL__FAILED_OPERATION} did not take on $1" \
        "AI_TOOLS_PATH=$1" "AI_TOOLS_RESULT=failed"
}

# _ai_tools_setfacl__report_walk_failures <scope> <failed-paths> <listing-status> <listing-error> -- warn, and log,
# how many paths a walk could not write, and that its listing did not complete where find's status, carried
# by the listing's end record, is not 0, with the first line find wrote to stderr where log.lib.sh's sanitizer loaded
# to print it. <scope> is empty for the main walk and ` under .git` for that pass.
_ai_tools_setfacl__report_walk_failures() {
    local scope="$1" listing_status="$3" listing_error="$4" paths scanned="the project"
    local -i failed="$2"
    [[ -z "${scope}" ]] || scanned=".git"
    if (( failed )); then
        paths="${failed} paths"; (( failed != 1 )) || paths="1 path"
        warn MSG-V7C5 "ACL changes failed on ${paths}${scope}. Other paths may have been updated."
        printf 'See /var/log/ai-tools/%s for the affected paths and failed operations.\n' "${AI_TOOLS_LOG_FILE}" >&2
        ai_tools_log__coded warning "${_warn_code}" "ACL changes failed on ${paths} under ${canonical}${scope:+/.git}" \
            "AI_TOOLS_RESULT=failed"
    fi
    if [[ "${listing_status}" != 0 ]]; then
        warn MSG-A7R8 "could not finish scanning ${scanned} (find exited ${listing_status:-without a status})."
        ai_tools_log__coded warning "${_warn_code}" \
            "could not finish scanning ${canonical}${scope:+/.git} (find exited ${listing_status:-without a status})${listing_error:+: ${listing_error}}" \
            "AI_TOOLS_RESULT=failed"
        if [[ -n "${listing_error}" ]] && declare -F ai_tools_log__sanitize >/dev/null 2>&1; then
            printf '  %s\n' "$(ai_tools_log__sanitize "${listing_error}")" >&2
            printf 'Some paths may have been skipped. Check the error.\n' >&2
        else
            printf 'Some paths may have been skipped.\n' >&2
        fi
    fi
}

# _ai_tools_setfacl__log_left_path <path> <kind> -- log a path the walk left, for another account's entry (`entry`)
# or for an ACL that did not read (`unread`), with what became of its permissions for others: removed, kept
# after a removal that did not take, or none to remove.
_ai_tools_setfacl__log_left_path() {
    local other_bits="none to remove"
    ! ${_AI_TOOLS_SETFACL__OTHER_BITS_REMOVED} || other_bits="removed"
    ! ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT} || other_bits="kept, the removal did not take"
    if [[ "$2" == entry ]]; then
        ai_tools_log__structured info "left $1 for ${_AI_TOOLS_SETFACL__LEFT_ENTRY} -- permissions for others: ${other_bits}" \
            "AI_TOOLS_PATH=$1"
    else
        ai_tools_log__structured info "left $1: its ACL did not read -- permissions for others: ${other_bits}" \
            "AI_TOOLS_PATH=$1"
    fi
}

# Walk the project's directories and files (skipping heavy trees, one filesystem) and ACL each. find emits a dir
# before its contents (pre-order), so when a dir is '!'-excluded or secret-named we record it as a skip-prefix and skip
# its whole subtree; an excluded/secret regular file is skipped on its own. The listing closes its stream with an end
# record carrying find's status and the first line it wrote to stderr, so the walk reads the listing's status apart
# from its own: `-ignore_readdir_race` keeps a path removed between the directory read and its stat from failing
# the listing, and any other non-zero status is a listing that did not complete. find's stdout goes to the walk
# through descriptor 3 while its stderr is captured. Every path is absolute, so the first field that is not one is
# the record.
ai_tools_skip_dirs__build_find_expression setfacl '' "${canonical}"
declare -a expr=( "${canonical}" -ignore_readdir_race -xdev "${AI_TOOLS_SKIP_DIRS__FIND_EXPRESSION[@]}" \
                  '(' -type d -o -type f ')' -print0 )

declare -i applied=0 walk_status=0
{ listing_status=0 listing_error=""
  listing_error="$(find "${expr[@]}" 2>&1 >&3)" || listing_status=$?
  printf 'end\0%d\0%s\0' "${listing_status}" "${listing_error%%$'\n'*}"; } 3>&1 \
    | { declare -a skip=()
        declare -i owneronly=0 thirdparty=0 drifted=0 rc=0 left_entry=0 left_unread=0 kept_entry=0 kept_unread=0
        declare -i other_bits_removed=0 failed=0
        declare root_thirdparty=false root_left_status=0 listing_end="" listing_error=""
        _under_skip() { local p; for p in "${skip[@]:-}"; do
            [[ -n "${p}" && ( "$1" == "${p}" || "$1" == "${p}/"* ) ]] && return 0; done; return 1; }
        while IFS= LC_ALL=C read -r -d '' p; do
            if [[ "${p}" != /* ]]; then
                if [[ "${p}" == end ]]; then
                    IFS= LC_ALL=C read -r -d '' listing_end || listing_end=""
                    IFS= LC_ALL=C read -r -d '' listing_error || listing_error=""
                fi
                break
            fi
            _under_skip "${p}" && continue
            # The project's `.git` is the `--with-git` pass's alone, the share the claim asks about: its subtree is
            # pruned here by name whatever the skip list holds, since an operator may clear SKIP_VCS_DIRS and a skip
            # list that did not load is empty. The entry itself goes to _safe_setfacl as `gitfile`, which grants
            # a worktree's or a submodule's pointer file like any other file and leaves a directory alone.
            mode_arg=""
            if [[ "${p}" == "${canonical}/.git" ]]; then skip+=("${p}"); mode_arg=gitfile; fi
            if _is_excluded "${p}" || _ai_tools_setfacl__is_secret_path "${p}"; then
                [[ -d "${p}" ]] && skip+=("${p}")     # skip the whole subtree of a dir
                continue
            fi
            rc=0; _safe_setfacl "${p}" "${mode_arg}" || rc=$?
            case "${rc}" in
                0) applied=$(( applied + 1 )) ;;
                1) failed=$(( failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}" ;;
                2) # A skipped DIRECTORY keeps its whole subtree out of the walk: an unreachable directory's contents
                   # cannot be granted through it, and descending would grant paths the operator sealed
                   # off at the parent. A strip that did not take is a write that failed, the path counted once.
                   if ${_AI_TOOLS_SETFACL__STRIP_FAILED}; then
                       failed=$(( failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}"
                   else
                       owneronly=$(( owneronly + 1 ))
                   fi
                   [[ -d "${p}" ]] && skip+=("${p}") ;;
                3) thirdparty=$(( thirdparty + 1 ))
                   # The project root decides whether the ACL grant happened at all -- see the same split
                   # in ai-tools-setgid.
                   [[ "${p}" == "${canonical}" ]] && root_thirdparty=true ;;
                4) drifted=$(( drifted + 1 )) ;;
                8|9) ;;
                6|7)
                    # A left directory keeps its subtree out of the walk, as an owner-only one does: a grant inside it
                    # would open what the claim left.
                    skip+=("${p}")
                    [[ "${p}" != "${canonical}" ]] || root_left_status="${rc}"
                    ! ${_AI_TOOLS_SETFACL__OTHER_BITS_REMOVED} || other_bits_removed=$(( other_bits_removed + 1 ))
                    if ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT}; then
                        failed=$(( failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}"
                    fi
                    if (( rc == 6 )); then
                        left_entry=$(( left_entry + 1 ))
                        ! ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT} || kept_entry=$(( kept_entry + 1 ))
                        _ai_tools_setfacl__log_left_path "${p}" entry
                    else
                        left_unread=$(( left_unread + 1 ))
                        ! ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT} || kept_unread=$(( kept_unread + 1 ))
                        _ai_tools_setfacl__log_left_path "${p}" unread
                    fi ;;
            esac
        done
        # The counts are local to this subshell (pipe); log them here. A project root the walk left is a walk
        # that did not apply, logged as failed like a write that did not take.
        walk_result=ok
        (( failed == 0 && root_left_status == 0 )) && [[ "${listing_end}" == 0 ]] || walk_result=failed
        if ${REMOVE_OTHER_BITS}; then
            printf 'removed %d\n' "${other_bits_removed}"
            ai_tools_log__structured info \
                "removed the permissions for others from ${other_bits_removed} path(s) the claim leaves under ${canonical}" \
                "AI_TOOLS_RESULT=${walk_result}"
        else
            ai_tools_log__structured info "ACL-normalized ${applied} path(s) under ${canonical}" \
                "AI_TOOLS_RESULT=${walk_result}"
        fi
        if (( owneronly )); then
            warn MSG-C9Z6 "left ${owneronly} owner-only path(s) (0600/0700) out of the sandbox account's reach"
            ai_tools_log__coded info "${_warn_code}" \
                "left ${owneronly} owner-only path(s) under ${canonical} out of the agent's reach"
        fi
        if (( drifted )); then
            warn MSG-X6T6 "left ${drifted} path(s) with a group other than ${GROUP} as they are, without the project ACL"
            ai_tools_log__coded info "${_warn_code}" \
                "left ${drifted} drifted path(s) under ${canonical} as they are (--skip-drifted)"
        fi
        # Surfaced for the same reason as the setgid walk's: the owner guard is the one skip that can leave a claim
        # reporting success having granted no access.
        if (( thirdparty )); then
            if ${root_thirdparty}; then
                warn MSG-M6H3 "the project directory itself is owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@ -- no ACL was applied, and the agent gets no access to this tree"
            else
                warn MSG-K8M2 "left ${thirdparty} path(s) owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@ untouched -- the agent gets no access to them"
            fi
            ai_tools_log__coded warning "${_warn_code}" \
                "left ${thirdparty} path(s) under ${canonical} untouched: owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@"
        fi
        _ai_tools_setfacl__report_left_paths "" "${left_entry}" "${left_unread}" "${kept_entry}" "${kept_unread}"
        _ai_tools_setfacl__report_walk_failures "" "${failed}" "${listing_end}" "${listing_error}"
        # The counts are this subshell's, so a project root the walk left, and a walk that did not complete, reach
        # the rest of the run as the status: 10 for a root left for an entry, 12 for one whose ACL did not read, ahead
        # of 13 for a path the walk could not write or a listing that did not complete.
        if (( root_left_status == 6 )); then exit 10; fi
        if (( root_left_status == 7 )); then exit 12; fi
        if [[ "${walk_result}" != ok ]]; then exit 13; fi
      } || walk_status=$?

# The walk exits 10, 12 or 13 for the outcomes its closing lines name; any other non-zero status is a walk that stopped,
# a match the libraries could not make among them, and a run that did not complete.
case "${walk_status}" in 0|10|12|13) ;; *) exit 1 ;; esac

# A project root the walk left is a grant that did not happen in either mode, reported apart from a completed walk's 0
# so the claim reports the step as not applied and why; it takes precedence over a path the walk could not write.
if ${REMOVE_OTHER_BITS}; then
    if (( walk_status == 10 )); then exit 4; fi
    if (( walk_status == 12 )); then exit 5; fi
    if (( walk_status == 13 )); then exit 1; fi
    exit 0
fi

# .git normalization (opt-in via `--with-git`): the main walk skips .git, but when the operator intends the agent
# to share git history, normalize it here in one pass -- group GROUP + setgid on its dirs and the same default+access
# group ACL, so commits the operator makes stay agent-accessible. Secret-named and '!'-excluded entries are still
# skipped (a stray credential committed into .git stays private). A `.git` FILE (submodule/worktree pointer)
# is not a tree to normalize, so the `-d` guard skips it. Idempotent. The loop runs in this shell (process substitution,
# not a pipe), so the counter survives, and its listing closes with the end record the main walk's does. A project root
# the main walk left for another account's entry, or for an ACL that did not read, takes `.git` with it: the pass keeps
# a skip list of its own, and `.git` sits under the root the walk left.
gitdir="${canonical}/.git"
git_incomplete=false
if ${WITH_GIT} && (( walk_status == 10 || walk_status == 12 )); then
    ai_tools_log__structured info "left ${gitdir} with the project root, which the walk left" "AI_TOOLS_PATH=${gitdir}"
elif ${WITH_GIT} && [[ -d "${gitdir}" ]] && ! _is_excluded "${gitdir}"; then
    declare -i git_applied=0
    declare -a gskip=()
    _under_gskip() { local q; for q in "${gskip[@]:-}"; do
        [[ -n "${q}" && ( "$1" == "${q}" || "$1" == "${q}/"* ) ]] && return 0; done; return 1; }
    declare -i git_owneronly=0 git_thirdparty=0 grc=0 git_left_entry=0 git_left_unread=0 git_kept_entry=0 git_kept_unread=0
    declare -i git_failed=0
    git_listing_end="" git_listing_error=""
    while IFS= LC_ALL=C read -r -d '' p; do
        if [[ "${p}" != /* ]]; then
            if [[ "${p}" == end ]]; then
                IFS= LC_ALL=C read -r -d '' git_listing_end || git_listing_end=""
                IFS= LC_ALL=C read -r -d '' git_listing_error || git_listing_error=""
            fi
            break
        fi
        _under_gskip "${p}" && continue
        if _is_excluded "${p}" || _ai_tools_setfacl__is_secret_path "${p}"; then
            [[ -d "${p}" ]] && gskip+=("${p}")        # skip a secret/excluded subtree whole
            continue
        fi
        grc=0; _safe_setfacl "${p}" normalize || grc=$?
        case "${grc}" in
            0) git_applied=$(( git_applied + 1 )) ;;
            1) git_failed=$(( git_failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}" ;;
            2) if ${_AI_TOOLS_SETFACL__STRIP_FAILED}; then
                   git_failed=$(( git_failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}"
               else
                   git_owneronly=$(( git_owneronly + 1 ))
               fi
               [[ -d "${p}" ]] && gskip+=("${p}") ;;
            3) git_thirdparty=$(( git_thirdparty + 1 )) ;;
            6|7)
                gskip+=("${p}")
                if ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT}; then
                    git_failed=$(( git_failed + 1 )); _ai_tools_setfacl__record_failed_path "${p}"
                fi
                if (( grc == 6 )); then
                    git_left_entry=$(( git_left_entry + 1 ))
                    ! ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT} || git_kept_entry=$(( git_kept_entry + 1 ))
                    _ai_tools_setfacl__log_left_path "${p}" entry
                else
                    git_left_unread=$(( git_left_unread + 1 ))
                    ! ${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT} || git_kept_unread=$(( git_kept_unread + 1 ))
                    _ai_tools_setfacl__log_left_path "${p}" unread
                fi ;;
        esac
    done < <(git_listing_status=0 git_listing_error=""
             { git_listing_error="$(find "${gitdir}" -ignore_readdir_race -xdev '(' -type d -o -type f ')' -print0 \
                 2>&1 >&3)" || git_listing_status=$?; } 3>&1
             printf 'end\0%d\0%s\0' "${git_listing_status}" "${git_listing_error%%$'\n'*}")
    (( git_failed == 0 )) && [[ "${git_listing_end}" == 0 ]] || git_incomplete=true
    git_result=ok; ! ${git_incomplete} || git_result=failed
    ai_tools_log__structured info \
        "normalized ${git_applied} path(s) under ${gitdir} (group ${GROUP}, setgid dirs, ACL)" \
        "AI_TOOLS_PATH=${gitdir}" "AI_TOOLS_RESULT=${git_result}"
    # `--with-git` is an explicit opt-in, so a .git the owner-only guard seals off is a share that did NOT happen.
    # Silence here would leave the operator believing history is shared.
    if (( git_owneronly )); then
        warn MSG-J8R8 "under .git, ${git_owneronly} owner-only path(s) were NOT shared (0600/0700) -- git history stays out of the sandbox account's reach"
        ai_tools_log__coded info "${_warn_code}" \
            "left ${git_owneronly} owner-only path(s) under ${gitdir} out of the agent's reach" \
            "AI_TOOLS_PATH=${gitdir}"
    fi
    # Same disclosure as the main walk, for the same reason the owner-only count is disclosed here: `--with-git` is
    # an explicit opt-in, so a share that did not happen must be said.
    if (( git_thirdparty )); then
        warn MSG-D8D7 "under .git, ${git_thirdparty} path(s) were NOT shared -- owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@"
        ai_tools_log__coded warning "${_warn_code}" \
            "left ${git_thirdparty} path(s) under ${gitdir} untouched: owned by neither ${PROJECTS_USER} nor @SANDBOX_USER@" \
            "AI_TOOLS_PATH=${gitdir}"
    fi
    _ai_tools_setfacl__report_left_paths " under .git" "${git_left_entry}" "${git_left_unread}" "${git_kept_entry}" \
        "${git_kept_unread}"
    _ai_tools_setfacl__report_walk_failures " under .git" "${git_failed}" "${git_listing_end}" "${git_listing_error}"
fi

# A project root the walk left is a grant that did not happen, reported apart from a completed walk's 0 so the claim
# reports the step as not applied and why, ahead of a path either pass could not write, which exits 1.
if (( walk_status == 10 )); then exit 4; fi
if (( walk_status == 12 )); then exit 5; fi
if (( walk_status == 13 )) || ${git_incomplete}; then exit 1; fi
exit 0
