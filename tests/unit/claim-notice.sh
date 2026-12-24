#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/claim-notice.sh
# Hermetic check of what the claim reports ahead of its first write. The owner-only refusal reads the owner-side read's
# mode of the project root and refuses a mode without a group or other bit, under one code for a root no registry line
# names and another for a listed one, and the refusal of a root whose ACL holds another account's masked entry,
# or did not read, takes the same pair of shapes; the root's verdict is read from the root's own record, so a reading
# without one refuses. The registered projects under a target are read in the claim's own shell, so a registry
# the readers refuse ends the claim. The traverse grant is not offered on an ancestor inside a registered project
# where its search bit would come into effect for another account's entry. The refusal of a path under a directory
# the operator cannot enter names, on a `--for` run, the traverse grant, the command again, the restore
# of the directory's ACL and the getfacl, the refusal of a path that does not exist names the listing to a verb
# that acts on a registered project, and a claim or a create overlapping an operator's ai-tools configuration directory
# is refused.
#
# Each function is read out of the checkout's ai-tools.sh as text, through extract_function, and run in a fresh shell
# with die stubbed; a 750 root passing and a run without `--for` are the controls. The printed grant and restore also
# run with the real setfacl over fixtures in the testdir, beside a control. No install, no root, no command
# of the CLI's. Skips outside a checkout.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly CLI="${ROOT}/src/usr/local/bin/ai-tools.sh"
if [[ ! -r "${CLI}" ]]; then
    skip "claim owner-only refusal" "not a source checkout (no ${CLI})"
    finish; exit
fi

mktestdir

section "ai-tools projects claim: an owner-only project root is refused before the first write (unit)"
refusal_text="$(extract_function "${CLI}" require_open_project_root)"
if [[ -z "${refusal_text}" ]]; then
    fail "ai-tools.sh does not define require_open_project_root() in the form this file reads"
    finish; exit
fi
# refusal_run <mode> <has-entry> : run the extracted function over /p with <mode> and <has-entry>; prints the stubbed
#   die's code where it refuses, then `rc=<status>`.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
refusal_run() {
    "${BASH}" -c '
        set -euo pipefail
        CREATE_LEFT_TREE=""
        die() { printf "%s\n" "$1"; exit 1; }
        eval "$1"
        rc=0; ( require_open_project_root /p "$2" "$3" ) || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${refusal_text}" "$1" "$2" 2>/dev/null
}
# refusal_left <mode> <has-entry> <create-left-tree> : the CREATE_LEFT_TREE the function leaves before its exit.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
refusal_left() {
    "${BASH}" -c '
        set -euo pipefail
        CREATE_LEFT_TREE="$4"
        die() { printf "left=%s\n" "${CREATE_LEFT_TREE}"; exit 1; }
        eval "$1"
        require_open_project_root /p "$2" "$3"
        printf "left=%s\n" "${CREATE_LEFT_TREE}"
    ' _ "${refusal_text}" "$1" "$2" "$3" 2>/dev/null || true
}

out="$(refusal_run 750 false)"
if [[ "${out}" == "rc=0" ]]; then
    pass "a 750 root passes, with no code printed (control)"
else
    fail "control: a 750 root did not pass, so the refusals below cannot be told from a function that refuses every mode: $(_san "${out}")"
fi
for row in "700 false MSG-H6J3 a first claim of a 700 root" "600 false MSG-H6J3 a first claim of a 600 root" \
           "500 false MSG-H6J3 a first claim of a 500 root" "2700 false MSG-H6J3 a first claim of a setgid 2700 root" \
           "700 true MSG-B5D2 a re-claim of a listed project whose root is 700"; do
    read -r mode has_entry code what <<<"${row}"
    out="$(refusal_run "${mode}" "${has_entry}")"
    if [[ "${out}" == "${code}"$'\n'"rc=1" ]]; then
        pass "${what} is refused under ${code} with exit 1"
    else
        fail "${what}: expected ${code} and rc=1, got $(_san "${out}")"
    fi
done
for mode in 710 701 755 ""; do
    out="$(refusal_run "${mode}" true)"
    [[ "${out}" == "rc=0" ]] && pass "a root at mode '${mode}' passes" \
        || fail "a root at mode '${mode}' printed: $(_san "${out}")"
done
out="$(refusal_left 700 false /p)"
[[ "${out}" == "left=" ]] \
    && pass "the refusal of a root projects create made clears the leftover-directory name, which would name a claim" \
    || fail "the refusal left the create's leftover-directory name set: $(_san "${out}")"
out="$(refusal_left 700 false /other)"
[[ "${out}" == "left=/other" ]] && pass "a leftover-directory name for another directory is kept" \
    || fail "the refusal changed another directory's leftover-directory name: $(_san "${out}")"

section "ai-tools projects claim: a root whose ACL holds another account's masked entry is refused (unit)"
# _ai_tools_ai_tools__require_project_root_without_masked_entry over the owner-side read's verdicts for the project
# root: `none` passes (the control), and `entry` and `unread` are refused under one code for a root no registry line
# names and another for a listed one, each with exit 1 and its reason; the leftover-directory name of projects create is
# cleared for that root alone.
masked_root_text="$(extract_function "${CLI}" _ai_tools_ai_tools__require_project_root_without_masked_entry)"
if [[ -z "${masked_root_text}" ]]; then
    fail "ai-tools.sh does not define _ai_tools_ai_tools__require_project_root_without_masked_entry() in the form this file reads"
else
    # masked_root_run <verdict> <detail> <has-entry> <create-left-tree> : the stubbed die's arguments, one per line,
    #   where it refuses, then `left=<CREATE_LEFT_TREE>` and `rc=<status>`.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    masked_root_run() {
        "${BASH}" -c '
            set -euo pipefail
            CREATE_LEFT_TREE="$5" OWNER_USER=op
            ai_tools_log__sanitize() { printf "%s" "$1"; }
            die() { printf "%s\n" "$@"; printf "left=%s\n" "${CREATE_LEFT_TREE}"; exit 1; }
            eval "$1"
            rc=0; ( _ai_tools_ai_tools__require_project_root_without_masked_entry /p "$2" "$3" "$4" ) || rc=$?
            printf "rc=%s\n" "${rc}"
        ' _ "${masked_root_text}" "$1" "$2" "$3" "$4" 2>/dev/null
    }
    out="$(masked_root_run none "" false "")"
    [[ "${out}" == "rc=0" ]] && pass "a root whose ACL names no entry passes, with no code printed (control)" \
        || fail "control: a root with verdict none did not pass: $(_san "${out}")"
    for row in "entry false MSG-F3Q3 a first claim of a root holding another account's masked entry" \
               "entry true MSG-W8K8 a re-claim of a listed or disabled root holding one" \
               "unread false MSG-F3Q3 a first claim of a root whose ACL did not read" \
               "unread true MSG-W8K8 a re-claim of a listed or disabled root whose ACL did not read"; do
        read -r verdict has_entry code what <<<"${row}"
        out="$(masked_root_run "${verdict}" "user:65534:rwx" "${has_entry}" /p)"
        if [[ "$(head -n 1 <<<"${out}")" == "${code}" && "$(tail -n 1 <<<"${out}")" == "rc=1" ]] \
                && command grep -qF "user:65534:rwx" <<<"${out}" && command grep -qx "left=" <<<"${out}"; then
            pass "${what} is refused under ${code} with exit 1, naming the reading, the leftover name cleared"
        else
            fail "${what}: expected ${code}, the reading and rc=1, got $(_san "${out}")"
        fi
    done
    out="$(masked_root_run unread EACCES false /p)"
    command grep -qF "did not read as op (EACCES)" <<<"${out}" && ! command grep -qF "Remove the entry" <<<"${out}" \
        && pass "the unread root's refusal names the read and does not name an entry to remove" \
        || fail "the unread root's refusal: $(_san "${out}")"
    out="$(masked_root_run entry user:65534:rwx false /other)"
    command grep -qx "left=/other" <<<"${out}" && pass "a leftover-directory name for another directory is kept" \
        || fail "the refusal changed another directory's leftover-directory name: $(_san "${out}")"
fi

section "ai-tools projects claim: the root's verdict is read from the root's own record (unit)"
# _ai_tools_ai_tools__read_claim_acl_review over a stubbed reader that returns a whole reading: a reading
# without a record of the project root leaves the root `unread`, and the masked-entry refusal takes that verdict
# under MSG-F3Q3; the root's ACL record and its `skip` record each read as `none`, the controls; and a record whose ACL
# text does not parse reads `unread` and leaves the scan incomplete. The checkout's project-permissions.lib.sh supplies
# the calculation; the walk runs over an empty fixture directory.
review_text="$(extract_function "${CLI}" _ai_tools_ai_tools__read_claim_acl_review)"
if [[ -z "${review_text}" || -z "${masked_root_text:-}" ]]; then
    fail "ai-tools.sh does not define _ai_tools_ai_tools__read_claim_acl_review() in the form this file reads"
else
    review_dir="${TESTDIR}/review"; mkdir -p "${review_dir}"
    # review_run <root-record> : the verdict, its detail and the scan's status, one per line, for a reading holding
    #   <root-record> (`acl`, `skip`, `unparsed` or `none`) and one record of another path.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    review_run() {
        "${BASH}" -c '
            set -euo pipefail
            source "$1"
            OWNER_USER="$(id -un)" SANDBOX_USER="$(id -un)" SANDBOX_GROUP="$(id -gn)" SCAN_EXCLUSIONS=()
            review_root_record="$3"
            ai_tools_log__sanitize() { printf "%s" "$1"; }
            ai_tools_skip_dirs__build_find_expression() { AI_TOOLS_SKIP_DIRS__FIND_EXPRESSION=(); }
            ai_tools_conf__is_path_excluded() { return 1; }
            claim_write_list() { :; }
            drift_walk_failure() { :; }
            _ai_tools_ai_tools__build_scan_covering_lines() { local -n _covering_out="$1"; _covering_out=(); }
            _ai_tools_ai_tools__is_secret_drift_path() { return 1; }
            ai_tools_project_permissions__read_project_acl_records() {
                local -n _records_out="$7"
                _records_out=()
                case "${review_root_record}" in
                    acl)      _records_out+=(acl "$3" d 750 0 "$(printf "user::rwx\ngroup::r-x\nother::---")") ;;
                    skip)     _records_out+=(skip "$3" d 700 0 owner-only) ;;
                    unparsed) _records_out+=(acl "$3" d 750 0 "user::rwx") ;;
                esac
                _records_out+=(acl "$3/other" f 640 0 "$(printf "user::rw-\ngroup::r--\nother::---")")
                return 0
            }
            eval "$2"
            local_paths=() status=0
            declare -A local_kinds=() local_details=()
            root_verdict="" root_detail="" scan_detail=""
            _ai_tools_ai_tools__read_claim_acl_review "$4" "$4" local_paths local_kinds local_details root_verdict \
                root_detail scan_detail || status=$?
            printf "%s\n%s\n%s\n" "${root_verdict}" "${root_detail}" "${status}"
        ' _ "${ROOT}/src/usr/local/lib/ai-tools/project-permissions.lib.sh" "${review_text}" "$1" "${review_dir}" 2>&1
    }
    review_case() {  # review_case <root-record> <want-verdict> <want-status> <what>
        local got verdict status
        got="$(review_run "$1")"
        verdict="$(head -n 1 <<<"${got}")" status="$(tail -n 1 <<<"${got}")"
        if [[ "${verdict}" == "$2" && "${status}" == "$3" ]]; then
            pass "$4 -> ${verdict}, scan status ${status}"
        else
            fail "$4 -> $(_san "${got}"), want $2 and scan status $3"
        fi
    }
    review_case acl none 0 "control: a reading holding the root's ACL record reads the root as none"
    review_case skip none 0 "control: a reading holding the root's skip record reads the root as none"
    review_case none unread 0 "a whole reading that holds no record of the root reads the root as unread"
    review_case unparsed unread 1 "a root record whose ACL text does not parse reads unread and the scan as incomplete"
    no_root_out="$(review_run none)"; no_root_verdict="${no_root_out%%$'\n'*}"
    out="$(masked_root_run "${no_root_verdict}" "the reading did not reach it" false "")"
    if [[ "$(head -n 1 <<<"${out}")" == MSG-F3Q3 && "$(tail -n 1 <<<"${out}")" == "rc=1" ]]; then
        pass "a scan without a record of the root refuses the claim under MSG-F3Q3 with exit 1"
    else
        fail "a scan without a record of the root: $(_san "${out}")"
    fi
fi

section "ai-tools projects claim: the registered projects under the target are read in the claim's own shell (unit)"
# _ai_tools_ai_tools__read_nested_registry_entries over fixture registries, read through the checkout's conf.lib.sh:
# the entries under the target, a disabled one among them, in file order; a target with none; a registry
# that does not exist; a registry the readers refuse, which ends the claim through die_registry_refused rather
# than reading as no project; and a count that is not the classifier's, under MSG-Q4V7.
nested_text="$(extract_function "${CLI}" _ai_tools_ai_tools__read_nested_registry_entries)"
conf_lib="${ROOT}/src/usr/local/lib/ai-tools/conf.lib.sh"
if [[ -z "${nested_text}" ]]; then
    fail "ai-tools.sh does not define _ai_tools_ai_tools__read_nested_registry_entries() in the form this file reads"
elif [[ ! -r "${conf_lib}" ]]; then
    fail "conf.lib.sh not readable at ${conf_lib}"
else
    mkdir -p "${TESTDIR}/nested/dev/app" "${TESTDIR}/nested/dev/tools" "${TESTDIR}/nested/dev/notes"
    nd="${TESTDIR}/nested/dev"
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${nd}/app" "% ${nd}/tools" "! ${nd}/notes" \
        > "${TESTDIR}/registry-nested"
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ relative/entry" > "${TESTDIR}/registry-refused"
    chmod 0600 "${TESTDIR}/registry-nested" "${TESTDIR}/registry-refused"
    # nested_run <registry> <dir> <class-nested> : the entries one per line, `rc=<status>`, or the stubbed die's lines.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    nested_run() {
        "${BASH}" -c '
            set -euo pipefail
            source "$5" 2>/dev/null
            ALLOWLIST="$2" REGISTRY_DISPLAY_PATH="~/.config/ai-tools/project-registry" CLASS_NESTED="$4"
            die() { printf "%s\n" "$@"; exit 1; }
            die_registry_refused() { printf "registry-refused\n"; exit 1; }
            eval "$1"
            entries=()
            rc=0; _ai_tools_ai_tools__read_nested_registry_entries "$3" entries || rc=$?
            printf "%s\n" "${entries[@]}"
            printf "rc=%s\n" "${rc}"
        ' _ "${nested_text}" "$1" "$2" "$3" "${conf_lib}" 2>/dev/null || true
    }
    out="$(nested_run "${TESTDIR}/registry-nested" "${nd}" 2)"
    [[ "${out}" == "${nd}/app"$'\n'"${nd}/tools"$'\n'"rc=0" ]] \
        && pass "the enabled and the disabled entry under the target are listed in file order, the excluded line is not" \
        || fail "the entries under the target: $(_san "${out}")"
    out="$(nested_run "${TESTDIR}/registry-nested" "${nd}/app" 0)"
    [[ "${out}" == $'\n'"rc=0" || "${out}" == "rc=0" ]] && pass "a target without an entry under it lists none" \
        || fail "a target without an entry under it: $(_san "${out}")"
    out="$(nested_run "${TESTDIR}/no-such-registry" "${nd}" 0)"
    [[ "${out}" == $'\n'"rc=0" || "${out}" == "rc=0" ]] && pass "a registry that does not exist holds no project" \
        || fail "a registry that does not exist: $(_san "${out}")"
    out="$(nested_run "${TESTDIR}/registry-refused" "${nd}" 0)"
    [[ "${out}" == "registry-refused" ]] && pass "a registry the readers refuse ends the claim, not read as no project" \
        || fail "a refused registry: $(_san "${out}")"
    out="$(nested_run "${TESTDIR}/registry-nested" "${nd}" 3)"
    [[ "$(head -n 1 <<<"${out}")" == MSG-Q4V7 ]] && command grep -qF "listed 2 project(s)" <<<"${out}" \
        && pass "a listing whose count is not the classifier's ends the claim under MSG-Q4V7" \
        || fail "a listing that disagrees with its count: $(_san "${out}")"
fi

section "ai-tools projects claim: the traverse grant is not offered where it widens an entry inside a project (unit)"
# _ai_tools_ai_tools__read_traverse_grant over fixture directories and registries, read through the checkout's
# conf.lib.sh and project-permissions.lib.sh. Inside a registered project, at its root, and inside a disabled one,
# a named entry that the grant's search bit brings into effect is named with the project and both masks, and so is
# the owning group's entry where the directory's group is another group; the same ACL outside every project, an entry
# without search, a mask that already holds it, a directory without a mask, and the owning group being the sandbox group
# each leave the grant offered. An ACL that does not read, a text holding a named entry without a mask, and a registry
# the readers refuse are status 2, and a valid base ACL is an offer. The sandbox group's id is answered by a getent
# stub, so the owning-group rows do not depend on the groups of the account running the file. find_blocking_ancestors is
# then run with the traverse and safe-paths readings stubbed: the conflict ends the walk at the directory with no grant
# listed, and the same walk outside a project lists it. grant_ancestor_traversal over a reading that changed
# after the review -- an offer at the review, then a blocking entry or a text that does not validate -- does not write,
# names the directory and the reason, does not print a setfacl command, and returns non-zero
# with TRAVERSAL_GRANT_WITHOUT_COMMAND set, the step the claim counts.
traverse_text=""
for fn in _ai_tools_ai_tools__read_traverse_grant find_blocking_ancestors grant_ancestor_traversal \
          _ai_tools_ai_tools__warn_traverse_grant_not_applied; do
    traverse_text+="$(extract_function "${CLI}" "${fn}")"$'\n'
done
traverse_text+="join_words() { local IFS=' '; printf '%s' \"\$*\"; }"$'\n'
pp_lib="${ROOT}/src/usr/local/lib/ai-tools/project-permissions.lib.sh"
if [[ "${traverse_text}" != *"_ai_tools_ai_tools__read_traverse_grant()"*"find_blocking_ancestors()"* ]]; then
    fail "ai-tools.sh does not define the traverse grant's conflict reading in the form this file reads"
elif ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    skip "the traverse grant's conflict reading" "setfacl or getfacl is not on this host"
else
    tw="${TESTDIR}/traverse"
    mkdir -p "${tw}/tg/n" "${tw}/tg/rw" "${tw}/tg/rx" "${tw}/tg/g" "${tw}/tg/plain" "${tw}/td/n" "${tw}/out/n"
    chmod 0755 "${tw}" "${tw}/tg" "${tw}/td" "${tw}/out"
    chmod 0700 "${tw}/tg/n" "${tw}/tg/rw" "${tw}/tg/rx" "${tw}/tg/g" "${tw}/tg/plain" "${tw}/td/n" "${tw}/out/n"
    setfacl -n -m "u:65533:r-x,m::---" "${tw}/tg/n" "${tw}/td/n" "${tw}/out/n"
    setfacl -n -m "u:65533:rw-,m::---" "${tw}/tg/rw"
    setfacl -n -m "u:65533:r-x,m::r-x" "${tw}/tg/rx"
    setfacl -n -m "g::r-x,m::---" "${tw}/tg/g"
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${tw}/tg" "% ${tw}/td" > "${tw}/registry"
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ relative/entry" > "${tw}/registry-refused"
    chmod 0600 "${tw}/registry" "${tw}/registry-refused"
    tw_gid="$(stat -c '%g' "${tw}/tg/g")"
    # traverse_run <registry> <dir> <sandbox-gid> [getfacl-fails|text=<acl>] : the reading's status and the names it
    #   set; `text=` makes getfacl print <acl>, its entries separated by `,`.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    traverse_run() {
        env SANDBOX_USER="${SANDBOX_USER}" SANDBOX_GROUP="${SANDBOX_GROUP}" "${BASH}" -c '
            set -euo pipefail
            source "$6" 2>/dev/null
            ALLOWLIST="$2" OWNER_USER="$(id -un)" stub_sandbox_gid="$4" stub_pp_lib="$7" stub_mode="$5"
            claim_load_libraries() { source "${stub_pp_lib}"; }
            getent() {
                if [[ "$1" == group && "$2" == "${SANDBOX_GROUP}" ]]; then
                    printf "%s:x:%s:\n" "$2" "${stub_sandbox_gid}"; return 0
                fi
                command getent "$@"
            }
            [[ "${stub_mode}" != getfacl-fails ]] || getfacl() { return 1; }
            [[ "${stub_mode}" != text=* ]] || getfacl() { tr "," "\n" <<<"${stub_mode#text=}"; }
            eval "$1"
            rc=0; _ai_tools_ai_tools__read_traverse_grant "$3" || rc=$?
            printf "rc=%s project=%s entry=%s masks=%s:%s\n" "${rc}" "${TRAVERSE_GRANT_BLOCKED_PROJECT:-}" \
                "${TRAVERSE_GRANT_BLOCKED_ENTRY:-}" "${TRAVERSE_GRANT_BLOCKED_CURRENT_MASK:-}" \
                "${TRAVERSE_GRANT_BLOCKED_PROPOSED_MASK:-}"
        ' _ "${traverse_text}" "$1" "$2" "$3" "${4:-}" "${conf_lib}" "${pp_lib}" 2>/dev/null || true
    }
    while IFS='|' read -r tr_dir tr_gid tr_want tr_what; do
        out="$(traverse_run "${tw}/registry" "${tw}/${tr_dir}" "${tr_gid}")"
        if [[ "${out}" == "${tr_want}" ]]; then
            pass "${tr_what}"
        else
            fail "${tr_what}: expected '${tr_want}', got $(_san "${out}")"
        fi
    done <<EOF
out/n|1|rc=0 project= entry= masks=:|outside every project, a named entry the grant would widen leaves the grant offered (control)
tg/n|1|rc=1 project=${tw}/tg entry=user:65533:r-x masks=---:--x|inside a registered project, that entry is named with the project and both masks
tg|1|rc=0 project= entry= masks=:|the registered project's own root without such an entry leaves the grant offered
td/n|1|rc=1 project=${tw}/td entry=user:65533:r-x masks=---:--x|inside a disabled project, that entry is named too
tg/rw|1|rc=0 project= entry= masks=:|an entry without search does not gain from the grant
tg/rx|1|rc=0 project= entry= masks=:|a mask that already holds search does not widen the entry
tg/plain|1|rc=0 project= entry= masks=:|a directory without a mask does not hold an entry the grant widens
tg/g|1|rc=1 project=${tw}/tg entry=group::r-x masks=---:--x|the owning group's entry is named where the group is another group
tg/g|${tw_gid}|rc=0 project= entry= masks=:|the owning group's entry is passed over where the group is the sandbox group
EOF
    setfacl -n -m "u:65533:r-x,m::---" "${tw}/tg"
    out="$(traverse_run "${tw}/registry" "${tw}/tg" 1)"
    [[ "${out}" == "rc=1 project=${tw}/tg entry=user:65533:r-x masks=---:--x" ]] \
        && pass "the registered project's own root holding that entry is named as the project" \
        || fail "the project root holding the entry: $(_san "${out}")"
    setfacl -b "${tw}/tg"; chmod 0755 "${tw}/tg"
    out="$(traverse_run "${tw}/registry" "${tw}/tg/n" 1 getfacl-fails)"
    [[ "${out}" == "rc=2 "* ]] && pass "an ACL that does not read is status 2, not the grant offered" \
        || fail "an ACL that does not read: $(_san "${out}")"
    out="$(traverse_run "${tw}/registry-refused" "${tw}/tg/n" 1)"
    [[ "${out}" == "rc=2 "* ]] && pass "a registry the readers refuse is status 2, not a directory outside every project" \
        || fail "a refused registry: $(_san "${out}")"
    out="$(traverse_run "${tw}/registry" "${tw}/tg/plain" 1 "text=user::rwx,user:65533:r-x,group::---,other::---")"
    [[ "${out}" == "rc=2 "* ]] && pass "a text holding a named entry without a mask is status 2, not a directory without a mask" \
        || fail "a named entry without a mask: $(_san "${out}")"
    out="$(traverse_run "${tw}/registry" "${tw}/tg/plain" 1 "text=user::rwx,group::---,other::---")"
    [[ "${out}" == "rc=0 project= entry= masks=:" ]] && pass "control: a valid base ACL inside a project is offered" \
        || fail "a valid base ACL: $(_san "${out}")"
    # apply_run <acl-at-apply> : the review reads tg/plain's real ACL and offers the grant; the apply reads <acl>
    #   (with `,` between entries) and decides from it. Prints the apply's status, whether a setfacl ran,
    #   whether the step lacks a command, and the output.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    apply_run() {
        env SANDBOX_USER="${SANDBOX_USER}" SANDBOX_GROUP="${SANDBOX_GROUP}" "${BASH}" -c '
            set -euo pipefail
            source "$4" 2>/dev/null
            ALLOWLIST="$2" OWNER_USER="$(id -un)" stub_pp_lib="$5" stub_fixture="$6" stub_apply_acl="$7"
            claim_load_libraries() { source "${stub_pp_lib}"; }
            getent() {
                if [[ "$1" == group && "$2" == "${SANDBOX_GROUP}" ]]; then printf "%s:x:1:\n" "$2"; return 0; fi
                command getent "$@"
            }
            agent_can_traverse() { [[ "$1" != "${stub_fixture}" && "$1" != "${stub_fixture}"/* ]]; }
            grantable_ancestor() { return 0; }
            ai_tools_log__sanitize() { printf "%s" "$1"; }
            say() { printf "%s\n" "$*"; }
            warn() { printf "WARN %s\n" "$@"; }
            run_as_owner() { "$@"; }
            setfacl() { printf "SETFACL-CALLED\n"; }
            eval "$1"
            find_blocking_ancestors "$3/inner"
            [[ " ${TRAVERSAL_GRANT_PATHS[*]} " == *" $3 "* ]] || { printf "review did not offer\n"; exit 0; }
            TRAVERSAL_GRANT_PATHS=("$3")
            getfacl() { tr "," "\n" <<<"${stub_apply_acl}"; }
            rc=0; grant_ancestor_traversal || rc=$?
            printf "rc=%s without-command=%s\n" "${rc}" "${TRAVERSAL_GRANT_WITHOUT_COMMAND}"
        ' _ "${traverse_text}" "${tw}/registry" "$1" "${conf_lib}" "${pp_lib}" "${tw}" "$2" 2>/dev/null || true
    }
    out="$(apply_run "${tw}/tg/plain" "user::rwx,user:65533:r-x,group::---,mask::---,other::---")"
    if [[ "${out}" == *"rc=1 without-command=true"* && "${out}" != *SETFACL-CALLED* && "${out}" != *"setfacl "* ]] \
            && grep -qxF "WARN Traverse access was not granted." <<<"${out}" \
            && grep -qF "would also give another account or group permission to enter this directory." <<<"${out}" \
            && grep -qF "user:65533:r-x" <<<"${out}"; then
        pass "an apply whose own reading blocks the grant does not write, names the entry, prints no command, and counts the step"
    else
        fail "the apply over a reading that blocks: $(_san "${out}")"
    fi
    out="$(apply_run "${tw}/tg/plain" "user::rwx,user:65533:r-x,group::---,other::---")"
    if [[ "${out}" == *"rc=1 without-command=true"* && "${out}" != *SETFACL-CALLED* && "${out}" != *"setfacl "* ]] \
            && grep -qxF "WARN The directory's ACL could not be verified." <<<"${out}"; then
        pass "an apply whose own reading does not validate does not write, prints no command, and counts the step"
    else
        fail "the apply over a reading that does not validate: $(_san "${out}")"
    fi
    out="$(apply_run "${tw}/tg/plain" "user::rwx,group::---,other::---")"
    if [[ "${out}" == *"rc=0 without-command=false"* && "${out}" == *SETFACL-CALLED* ]]; then
        pass "control: an apply whose own reading offers the grant writes it"
    else
        fail "control: the apply over a reading that offers: $(_san "${out}")"
    fi
    # walk_run <dir> : find_blocking_ancestors with every fixture directory read as blocking and grantable.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    walk_run() {
        env SANDBOX_USER="${SANDBOX_USER}" SANDBOX_GROUP="${SANDBOX_GROUP}" "${BASH}" -c '
            set -euo pipefail
            source "$4" 2>/dev/null
            ALLOWLIST="$2" OWNER_USER="$(id -un)" stub_pp_lib="$5" stub_fixture="$6"
            claim_load_libraries() { source "${stub_pp_lib}"; }
            getent() {
                if [[ "$1" == group && "$2" == "${SANDBOX_GROUP}" ]]; then printf "%s:x:1:\n" "$2"; return 0; fi
                command getent "$@"
            }
            agent_can_traverse() { [[ "$1" != "${stub_fixture}" && "$1" != "${stub_fixture}"/* ]]; }
            grantable_ancestor() { return 0; }
            eval "$1"
            find_blocking_ancestors "$3"
            printf "blocked=%s entry=%s grants=%s\n" "${TRAVERSAL_BLOCKED_PATH}" "${TRAVERSAL_BLOCKED_ENTRY}" \
                "${TRAVERSAL_GRANT_PATHS[*]}"
        ' _ "${traverse_text}" "${tw}/registry" "$1" "${conf_lib}" "${pp_lib}" "${tw}" 2>/dev/null || true
    }
    out="$(walk_run "${tw}/tg/n/inner")"
    [[ "${out}" == "blocked=${tw}/tg/n entry=user:65533:r-x grants=" ]] \
        && pass "the walk ends at the directory the grant would widen an entry on, with no grant listed" \
        || fail "the walk inside a project: $(_san "${out}")"
    out="$(walk_run "${tw}/out/n/inner")"
    [[ "${out}" == "blocked= entry= grants=${tw}/out/n ${tw}/out ${tw}" ]] \
        && pass "the same walk outside every project lists each blocking directory for the grant (control)" \
        || fail "the walk outside a project: $(_san "${out}")"
fi

section "ai-tools projects: a path under a directory the operator cannot enter names the grant's whole round trip (unit)"
# refuse_unreachable_path and the functions it calls, read as text and run with die stubbed to print its arguments one
# per line, the sanitizer an identity, grantable_ancestor answering the case's status and getfacl printing the case's
# ACL for the blocked directory, its accounts by id under `-n` and by name otherwise, with id and getent answering
# for the fixture's accounts. join_words is a one-line definition, which extract_function would read on past, so it is
# defined here as written.
unreachable_text="join_words() { local IFS=' '; printf '%s' \"\$*\"; }"$'\n'
for fn in _quote_path _ai_tools_ai_tools__format_current_command _ai_tools_ai_tools__read_traverse_grant \
          _ai_tools_ai_tools__plan_traverse_restore refuse_unreachable_path; do
    unreachable_text+="$(extract_function "${CLI}" "${fn}")"$'\n'
done
# unreachable_run <command> <for-operator> <grant-status> <acl|-> : the refusal of /home/svc/a dir/p
#   under /home/svc/.config, whose ACL is <acl> with `,` between entries; `-` makes getfacl fail.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
unreachable_run() {
    "${BASH}" -c '
        set -euo pipefail
        IFS=$'"'"'\n\t'"'"'
        GRANT_STATUS="$4" FIXTURE_ACL="$5"
        INVOKING_USER=op OWNER_USER=svc FOR_OPERATOR="$3" SANDBOX_USER=ai-tools SANDBOX_GROUP=ai-tools ALLOWLIST=""
        SANDBOX_ROOT=/var/opt/ai-tools/sandbox-projects stub_pp_lib="$6"
        COMMAND="$2"; COMMAND_TOKENS=2
        IFS=" " read -r -a COMMAND_LINE <<<"${COMMAND}"; COMMAND_LINE+=("/home/svc/a dir/p")
        ai_tools_log__sanitize() { printf "%s" "$1"; }
        grantable_ancestor() { return "${GRANT_STATUS}"; }
        claim_load_libraries() { source "${stub_pp_lib}"; }
        id() { case "${2:-}" in op) printf "1001\n" ;; svc) printf "1002\n" ;; ai-tools) printf "1003\n" ;; *) return 1 ;; esac; }
        getent() { [[ "$1" == group && "$2" == ai-tools ]] && { printf "ai-tools:x:1003:\n"; return 0; }; return 2; }
        stat() { printf "1002\n"; }
        getfacl() {
            [[ "${FIXTURE_ACL}" != - ]] || return 1
            local argument numeric=false
            for argument in "$@"; do [[ "${argument}" != -n ]] || numeric=true; done
            if ${numeric}; then tr "," "\n" <<<"${FIXTURE_ACL//user:op:/user:1001:}"
            else tr "," "\n" <<<"${FIXTURE_ACL}"; fi
        }
        die() { printf "%s\n" "$@"; exit 1; }
        eval "$1"
        refuse_unreachable_path "/home/svc/a dir/p" /home/svc/.config
    ' _ "${unreachable_text}" "$1" "$2" "$3" "$4" "${pp_lib}" 2>/dev/null || true
}
# unreachable_line_number <output> <line> : the number of the line equal to <line>, or 0.
unreachable_line_number() { grep -nxF -- "$2" <<<"$1" | awk -F: 'NR == 1 { print $1 }' || true; }
# unreachable_round_trip <output> <grant> <restore> : succeed when <output> opens with MSG-D4Z6 and names <grant>,
#   the unclaim again with --for, <restore> and the getfacl, in that order.
unreachable_round_trip() {
    local grant rerun restore check
    grant="$(unreachable_line_number "$1" "    setfacl $2 -- /home/svc/.config")"
    rerun="$(unreachable_line_number "$1" '    atr projects unclaim --for svc /home/svc/a\ dir/p')"
    restore="$(unreachable_line_number "$1" "    setfacl $3 -- /home/svc/.config")"
    check="$(unreachable_line_number "$1" '    getfacl -p /home/svc/.config')"
    [[ "$(head -n 1 <<<"$1")" == MSG-D4Z6 ]] && (( ${grant:-0} > 0 && ${rerun:-0} > grant && ${restore:-0} > rerun \
        && ${check:-0} > restore ))
}

out="$(unreachable_run "projects unclaim" svc 0 "user::rwx,group::---,other::---")"
unreachable_round_trip "${out}" "-n -m u:op:--x -m m::--x" "-n -x u:op,m::" \
    && pass "a directory with no ACL takes the grant under -n with the mask set, and the restore removes the entry and the mask" \
    || fail "the round trip over a directory with no ACL: $(_san "${out}")"
out="$(unreachable_run "projects unclaim" svc 0 "user::rwx,user:12345:rwx,group::---,mask::---,other::---")"
unreachable_round_trip "${out}" "-n -m u:op:--x -m m::--x" "-n -x u:op -m m::---" \
    && pass "a masked entry of another account: the grant keeps -n, and the restore sets the mask back to ---" \
    || fail "the round trip over a masked entry: $(_san "${out}")"
if grep -qF "these entries can pass through it too:" <<<"${out}" && grep -qxF "      user:12345 rwx" <<<"${out}" \
        && (( $(unreachable_line_number "${out}" "      user:12345 rwx") \
              < $(unreachable_line_number "${out}" "    setfacl -n -m u:op:--x -m m::--x -- /home/svc/.config") )); then
    pass "the masked entry that holds execute is named ahead of the grant as one the raised mask lets pass"
else
    fail "the refusal did not name the entry the raised mask lets pass: $(_san "${out}")"
fi
out="$(unreachable_run "projects unclaim" svc 0 "user::rwx,user:12345:r--,group::---,mask::---,other::---")"
grep -qF "can pass through it too" <<<"${out}" && fail "an entry without execute was named as one that passes: $(_san "${out}")" \
    || pass "a masked entry without execute is not named as one the raised mask lets pass"
out="$(unreachable_run "projects unclaim" svc 0 "user::rwx,user:op:r--,group::---,mask::r--,other::---")"
unreachable_round_trip "${out}" "-n -m u:op:--x -m m::r-x" "-n -m u:op:r-- -m m::r--" \
    && pass "an entry the operator already holds is restored to its permissions, not removed" \
    || fail "the round trip over the operator's own entry: $(_san "${out}")"
if (( $(unreachable_line_number "${out}" '    atr projects unclaim --for svc /home/svc/a\ dir/p') > 0 )) \
        && ! grep -qF "Put the project in a directory" <<<"${out}"; then
    pass "a --for unclaim does not offer a location for a project it releases"
else
    fail "a --for unclaim offers moving a project it releases, or was not refused: $(_san "${out}")"
fi
out="$(unreachable_run "projects claim" svc 0 "user::rwx,group::---,other::---")"
grep -qF "Put the project in a directory both op and svc reach" <<<"${out}" \
    && (( $(unreachable_line_number "${out}" '    atr projects claim --for svc /home/svc/a\ dir/p') > 0 )) \
    && pass "a --for claim offers a location both accounts reach beside the grant's round trip" \
    || fail "the --for claim refusal: $(_san "${out}")"
for row in "-|an ACL getfacl does not read" "user::rwx,group::---,mask::rw,other::---|a mask outside the rwx shape"; do
    out="$(unreachable_run "projects unclaim" svc 0 "${row%%|*}")"
    if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && ! grep -qF "setfacl" <<<"${out}"; then
        pass "${row#*|} is refused under MSG-D4Z6 and not offered a grant"
    else
        fail "${row#*|} was offered a grant: $(_san "${out}")"
    fi
done
out="$(unreachable_run "projects claim" svc 1 "user::rwx,group::---,other::---")"
if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && ! grep -qF "setfacl" <<<"${out}"; then
    pass "a directory grantable_ancestor refuses is refused under MSG-D4Z6 and not offered a grant"
else
    fail "a directory no grant may cover: $(_san "${out}")"
fi
out="$(unreachable_run "projects claim" "" 0 "user::rwx,group::---,other::---")"
if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && ! grep -qF "setfacl" <<<"${out}" && ! grep -qF "Put the project" <<<"${out}"; then
    pass "a run without --for is refused under MSG-D4Z6 with no remedy for another account"
else
    fail "the refusal without --for: $(_san "${out}")"
fi

# The printed grant and restore run with the real setfacl over a fixture directory, holding another account's masked
# entry and, in the second case, the invoker's own entry: the ACL after the restore must equal the ACL before the grant.
# `getfacl -c -E` reads each entry's permissions as written, so a mask a recalculation raised shows as a changed line.
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    invoker="$(id -un)"
    # acl_round_trip <dir> <setup-spec> : apply <setup-spec>, plan the grant and the restore for the invoker
    #   through the extracted functions, apply both, and print `same` where the ACL is back, else both readings.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    acl_round_trip() {
        "${BASH}" -c '
            set -euo pipefail
            dir="$2" invoker="$4"
            setfacl -n --set "$3" -- "${dir}"
            before="$(getfacl -p -c -E -- "${dir}")"
            SANDBOX_USER=ai-tools SANDBOX_GROUP=ai-tools OWNER_USER="${invoker}" ALLOWLIST="" stub_pp_lib="$5"
            claim_load_libraries() { source "${stub_pp_lib}"; }
            eval "$1"
            restore_argv=()
            _ai_tools_ai_tools__read_traverse_grant "${dir}" "${invoker}"
            grant_argv=("${TRAVERSE_GRANT_ARGV[@]}")
            _ai_tools_ai_tools__plan_traverse_restore "${dir}" "${invoker}" restore_argv
            setfacl "${grant_argv[@]}" -- "${dir}"
            granted="$(getfacl -p -c -E -- "${dir}")"
            grep -qx "user:${invoker}:--x" <<<"${granted}" || { printf "grant not applied: %s\n" "${granted}"; exit 0; }
            setfacl "${restore_argv[@]}" -- "${dir}"
            after="$(getfacl -p -c -E -- "${dir}")"
            [[ "${after}" == "${before}" ]] && printf "same\n" || printf "before: %s | after: %s\n" "${before}" "${after}"
        ' _ "${unreachable_text}" "$1" "$2" "${invoker}" "${pp_lib}" 2>&1 || true
    }
    mkdir "${TESTDIR}/control" "${TESTDIR}/basic" "${TESTDIR}/masked" "${TESTDIR}/own-entry"
    # The control: `setfacl -m` and `setfacl -x` without `-n` recalculate the mask, so the same fixture does not come
    # back.
    setfacl -n --set "u::rwx,u:12345:rwx,g::---,m::---,o::---" -- "${TESTDIR}/control"
    before="$(getfacl -p -c -E -- "${TESTDIR}/control")"
    setfacl -m "u:${invoker}:--x" -- "${TESTDIR}/control"; setfacl -x "u:${invoker}" -- "${TESTDIR}/control"
    if [[ "$(getfacl -p -c -E -- "${TESTDIR}/control")" != "${before}" ]]; then
        note "control: a grant and removal without -n raise another account's masked entry" "the comparison sees it"
    else
        fail "control: the recalculating grant left the ACL as it was, so the rows below prove nothing"
    fi
    out="$(acl_round_trip "${TESTDIR}/basic" "u::rwx,g::r-x,o::---")"
    [[ "${out}" == same ]] && pass "real setfacl: a directory with no ACL is back without a mask entry after the round trip" \
        || fail "real setfacl over a directory with no ACL: $(_san "${out}")"
    out="$(acl_round_trip "${TESTDIR}/masked" "u::rwx,u:12345:rwx,g::---,m::---,o::---")"
    [[ "${out}" == same ]] && pass "real setfacl: another account's masked entry is back at --- after the round trip" \
        || fail "real setfacl over a masked entry: $(_san "${out}")"
    out="$(acl_round_trip "${TESTDIR}/own-entry" "u::rwx,u:12345:rwx,u:${invoker}:r--,g::---,m::r--,o::---")"
    [[ "${out}" == same ]] && pass "real setfacl: the invoker's own r-- entry and the mask are back after the round trip" \
        || fail "real setfacl over the invoker's own entry: $(_san "${out}")"
else
    skip "the round trip with the real setfacl" "setfacl or getfacl is not installed"
fi

section "ai-tools projects: a path that does not exist names the listing to a verb that acts on a registered project (unit)"
# resolve_existing_path read as text, with the walk finding no directory the operator cannot enter, die printing its
# arguments and format_projects_command the composer's own text.
missing_text="$(extract_function "${CLI}" resolve_existing_path)"$'\n'"$(extract_function "${CLI}" format_projects_command)"
# missing_run <command> <for-operator> : the refusal of /nonexistent/p.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
missing_run() {
    "${BASH}" -c '
        set -euo pipefail
        IFS=$'"'"'\n\t'"'"'
        COMMAND="$2" FOR_OPERATOR="$3"; FOR_ALLOWED_VERBS=("projects list" "projects unclaim")
        ai_tools_log__sanitize() { printf "%s" "$1"; }
        find_invoker_traversal_blocker() { return 1; }
        refuse_control_character_path() { :; }
        die() { printf "%s\n" "$@"; exit 1; }
        eval "$1"
        resolve_existing_path /nonexistent/p
    ' _ "${missing_text}" "$1" "$2" 2>/dev/null || true
}
out="$(missing_run "projects unclaim" svc)"
if [[ "$(head -n 1 <<<"${out}")" == MSG-Z3B2 ]] && grep -qxF "       atr projects --for svc" <<<"${out}"; then
    pass "a --for unclaim of a path that does not exist is refused under MSG-Z3B2, naming the listing with --for"
else
    fail "the unclaim of a missing path: $(_san "${out}")"
fi
out="$(missing_run "projects claim" "")"
if [[ "$(head -n 1 <<<"${out}")" == MSG-Z3B2 ]] && ! grep -qF "atr projects" <<<"${out}"; then
    pass "a claim of a path that does not exist is refused under MSG-Z3B2 without naming the listing"
else
    fail "the claim of a missing path: $(_san "${out}")"
fi

section "ai-tools projects claim and create: a path overlapping an operator's ai-tools configuration is refused (unit)"
# _ai_tools_ai_tools__require_outside_operator_config read as text over the checkout's safe-paths.lib.sh, whose reader
# makes the decision, with OPERATORS stubbed to the case's list, getent answering from a table, the list read failing
# with CONFIG_READ_STATUS or marked invalid with CONFIG_LIST_INVALID where set -- `gone` absent (exit 2), `broken`
# a failed lookup (exit 1), `relative` a home that is not an absolute path, `linked` a home in the testdir whose .config
# is a symbolic link -- and die printing its code.
config_text="$(extract_function "${CLI}" _ai_tools_ai_tools__require_outside_operator_config)"
mkdir -p "${TESTDIR}/linked-home" "${TESTDIR}/elsewhere/ai-tools/project"
ln -s "${TESTDIR}/elsewhere" "${TESTDIR}/linked-home/.config"
# config_run <path> [<operator>...] : prints the stubbed die's code where the guard refuses, then `rc=<status>`.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
config_run() {
    "${BASH}" -c '
        set -euo pipefail
        IFS=$'"'"'\n\t'"'"'
        FIXTURE_OPERATORS=("${@:5}") LINKED_HOME="$3"
        source "$4"
        INVOKING_USER=op OWNER_USER=svc SANDBOX_ROOT=/var/opt/ai-tools/sandbox-projects
        READ_STATUS="${CONFIG_READ_STATUS:-0}"
        ai_tools_conf__read_list() { (( READ_STATUS == 0 )) || return "${READ_STATUS}"
                                     local -n _listed_operators="$1"; _listed_operators=("${FIXTURE_OPERATORS[@]}")
                                     ai_tools_conf__list_invalid="${CONFIG_LIST_INVALID:-0}"
                                     (( ! ai_tools_conf__list_invalid )) || _listed_operators=(); }
        getent() { case "$2" in op) printf "op:x:1:1::/nonexistent-home/op:/bin/bash\n" ;;
                                svc) printf "svc:x:2:2::/nonexistent-home/svc:/bin/bash\n" ;;
                                relative) printf "relative:x:3:3::relative-home:/bin/bash\n" ;;
                                linked) printf "linked:x:4:4::%s:/bin/bash\n" "${LINKED_HOME}" ;;
                                broken) return 1 ;; *) return 2 ;; esac; }
        ai_tools_log__sanitize() { printf "%s" "$1"; }
        die() { printf "%s\n" "$1"; exit 1; }
        eval "$1"
        rc=0; ( _ai_tools_ai_tools__require_outside_operator_config "$2" claim ) || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${config_text}" "$1" "${TESTDIR}/linked-home" "${ROOT}/src/usr/local/lib/ai-tools/safe-paths.lib.sh" "${@:2}" \
        2>/dev/null
}
for path in /nonexistent-home/svc/.config/ai-tools-other /nonexistent-home/svc/projects/api /nonexistent-home/svc/.configx; do
    out="$(config_run "${path}" op svc)"
    [[ "${out}" == "rc=0" ]] && pass "${path#/nonexistent-home/} passes" || fail "${path} was refused: $(_san "${out}")"
done
for path in /nonexistent-home/svc/.config/ai-tools/llamacpp /nonexistent-home/svc/.config/ai-tools /nonexistent-home/op/.config/ai-tools/a/b \
            /nonexistent-home/svc/.config; do
    out="$(config_run "${path}" op svc)"
    [[ "${out}" == "MSG-U4F6"$'\n'"rc=1" ]] && pass "${path#/nonexistent-home/} is refused under MSG-U4F6" \
        || fail "${path}: expected MSG-U4F6 and rc=1, got $(_san "${out}")"
done
out="$(config_run /nonexistent-home/svc/projects/api op svc gone)"
[[ "${out}" == "rc=0" ]] && pass "an operator the account database does not hold has no configuration to guard" \
    || fail "an absent operator: $(_san "${out}")"
for operator in broken relative; do
    out="$(config_run /nonexistent-home/svc/projects/api op svc "${operator}")"
    [[ "${out}" == "MSG-M2F2"$'\n'"rc=1" ]] && pass "an operator whose lookup gives no absolute home (${operator}) refuses under MSG-M2F2" \
        || fail "the ${operator} operator: expected MSG-M2F2 and rc=1, got $(_san "${out}")"
done
out="$(CONFIG_READ_STATUS=2 config_run /nonexistent-home/svc/projects/api op svc)"
[[ "${out}" == "MSG-E2N5"$'\n'"rc=1" ]] && pass "an operator.conf the reader could not read refuses under MSG-E2N5" \
    || fail "an unreadable operator.conf: expected MSG-E2N5 and rc=1, got $(_san "${out}")"
out="$(CONFIG_LIST_INVALID=1 config_run /nonexistent-home/svc/projects/api op svc)"
[[ "${out}" == "MSG-E2N5"$'\n'"rc=1" ]] && pass "an OPERATORS value the reader marks invalid refuses under MSG-E2N5" \
    || fail "a malformed OPERATORS value: expected MSG-E2N5 and rc=1, got $(_san "${out}")"
out="$(CONFIG_READ_STATUS=1 config_run /nonexistent-home/svc/.config/ai-tools/p op svc)"
[[ "${out}" == "MSG-U4F6"$'\n'"rc=1" ]] \
    && pass "an absent OPERATORS key is an empty set, and the target's configuration is still refused" \
    || fail "an absent OPERATORS key: expected MSG-U4F6 and rc=1, got $(_san "${out}")"
out="$(config_run "${TESTDIR}/elsewhere/ai-tools/project" op svc linked)"
[[ "${out}" == "MSG-U4F6"$'\n'"rc=1" ]] \
    && pass "a configuration directory reached through a symbolic link in a home this account enters is refused" \
    || fail "the linked configuration: expected MSG-U4F6 and rc=1, got $(_san "${out}")"

finish
