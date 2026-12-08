#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/claim-notice.sh
# Hermetic check of what the claim reports ahead of its first write. The owner-only refusal reads the owner-side read's
# mode of the project root and refuses a mode without a group or other bit, under one code for a root no registry line
# names and another for a listed one. The refusal of a path under a directory the operator cannot enter names,
# on a `--for` run, the traverse grant, the command again, the grant's removal and the getfacl that shows it gone,
# the refusal of a path that does not exist names the listing to a verb that acts on a registered project, and a claim
# or a create inside an operator's ai-tools configuration directory is refused.
#
# Each function is read out of the checkout's ai-tools.sh as text, through extract_function, and run in a fresh shell
# with die stubbed; a 750 root passing and a run without `--for` are the controls. Pure: no install, no root, no command
# of the CLI's. Skips outside a checkout.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly CLI="${ROOT}/src/usr/local/bin/ai-tools.sh"
if [[ ! -r "${CLI}" ]]; then
    skip "claim owner-only refusal" "not a source checkout (no ${CLI})"
    finish; exit
fi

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

section "ai-tools projects: a path under a directory the operator cannot enter names the grant's whole round trip (unit)"
# refuse_unreachable_path and the two formatters it calls, read as text and run with die stubbed to print its arguments
# one per line, the sanitizer an identity and grantable_ancestor answering the case's status.
unreachable_text=""
for fn in _quote_path format_current_command refuse_unreachable_path; do
    unreachable_text+="$(extract_function "${CLI}" "${fn}")"$'\n'
done
# unreachable_run <command> <for-operator> <grant-status> : the refusal of /home/svc/a dir/p under /home/svc/.config.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
unreachable_run() {
    "${BASH}" -c '
        set -euo pipefail
        IFS=$'"'"'\n\t'"'"'
        GRANT_STATUS="$4" INVOKING_USER=op OWNER_USER=svc FOR_OPERATOR="$3" SANDBOX_ROOT=/var/opt/ai-tools/sandbox-projects
        COMMAND="$2"; COMMAND_TOKENS=2
        IFS=" " read -r -a COMMAND_LINE <<<"${COMMAND}"; COMMAND_LINE+=("/home/svc/a dir/p")
        ai_tools_log__sanitize() { printf "%s" "$1"; }
        grantable_ancestor() { return "${GRANT_STATUS}"; }
        die() { printf "%s\n" "$@"; exit 1; }
        eval "$1"
        refuse_unreachable_path "/home/svc/a dir/p" /home/svc/.config
    ' _ "${unreachable_text}" "$1" "$2" "$3" 2>/dev/null || true
}
# unreachable_line_number <output> <line> : the number of the line equal to <line>, or 0.
unreachable_line_number() { grep -nxF -- "$2" <<<"$1" | awk -F: 'NR == 1 { print $1 }' || true; }

out="$(unreachable_run "projects unclaim" svc 0)"
grant="$(unreachable_line_number "${out}" '    setfacl -m u:op:--x /home/svc/.config')"
rerun="$(unreachable_line_number "${out}" '    atr projects unclaim --for svc /home/svc/a\ dir/p')"
revoke="$(unreachable_line_number "${out}" '    setfacl -x u:op /home/svc/.config')"
check="$(unreachable_line_number "${out}" '    getfacl -p /home/svc/.config')"
if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && (( ${grant:-0} > 0 && rerun > grant && revoke > rerun && check > revoke )); then
    pass "a --for unclaim names the grant, the same command again with --for, the grant's removal and the getfacl, in that order"
else
    fail "the --for unclaim refusal did not name the round trip in order: $(_san "${out}")"
fi
if (( ${grant:-0} > 0 )) && ! grep -qF "Put the project in a directory" <<<"${out}"; then
    pass "a --for unclaim does not offer a location for a project it releases"
else
    fail "a --for unclaim offers moving a project it releases, or was not refused: $(_san "${out}")"
fi
out="$(unreachable_run "projects claim" svc 0)"
grep -qF "Put the project in a directory both op and svc reach" <<<"${out}" \
    && (( $(unreachable_line_number "${out}" '    atr projects claim --for svc /home/svc/a\ dir/p') > 0 )) \
    && pass "a --for claim offers a location both accounts reach beside the grant's round trip" \
    || fail "the --for claim refusal: $(_san "${out}")"
out="$(unreachable_run "projects claim" svc 1)"
if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && ! grep -qF "setfacl" <<<"${out}"; then
    pass "a directory grantable_ancestor refuses is refused under MSG-D4Z6 and not offered a grant"
else
    fail "a directory no grant may cover: $(_san "${out}")"
fi
out="$(unreachable_run "projects claim" "" 0)"
if [[ "$(head -n 1 <<<"${out}")" == MSG-D4Z6 ]] && ! grep -qF "setfacl" <<<"${out}" && ! grep -qF "Put the project" <<<"${out}"; then
    pass "a run without --for is refused under MSG-D4Z6 with no remedy for another account"
else
    fail "the refusal without --for: $(_san "${out}")"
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

section "ai-tools projects claim and create: a path inside an operator's ai-tools configuration is refused (unit)"
# require_outside_operator_config read as text, with OPERATORS stubbed to two operators, getent answering their homes
# from a table, and die printing its code. The homes need not exist: each config directory is resolved with `realpath -m`.
config_text="$(extract_function "${CLI}" require_outside_operator_config)"
# config_run <path> : prints the stubbed die's code where the guard refuses, then `rc=<status>`.
# shellcheck disable=SC2016  # the inner shell expands these, not this one
config_run() {
    "${BASH}" -c '
        set -euo pipefail
        IFS=$'"'"'\n\t'"'"'
        INVOKING_USER=op OWNER_USER=svc SANDBOX_ROOT=/var/opt/ai-tools/sandbox-projects
        ai_tools_conf__read_list() { local -n _ops="$1"; _ops=(op svc); }
        getent() { case "$2" in op) printf "op:x:1:1::/nonexistent-home/op:/bin/bash\n" ;;
                                svc) printf "svc:x:2:2::/nonexistent-home/svc:/bin/bash\n" ;; *) return 2 ;; esac; }
        ai_tools_log__sanitize() { printf "%s" "$1"; }
        die() { printf "%s\n" "$1"; exit 1; }
        eval "$1"
        rc=0; ( require_outside_operator_config "$2" claim ) || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${config_text}" "$1" 2>/dev/null
}
for path in /nonexistent-home/svc/.config/ai-tools-other /nonexistent-home/svc/.config /nonexistent-home/svc/projects/api; do
    out="$(config_run "${path}")"
    [[ "${out}" == "rc=0" ]] && pass "${path#/nonexistent-home/} passes" || fail "${path} was refused: $(_san "${out}")"
done
for path in /nonexistent-home/svc/.config/ai-tools/llamacpp /nonexistent-home/svc/.config/ai-tools /nonexistent-home/op/.config/ai-tools/a/b; do
    out="$(config_run "${path}")"
    [[ "${out}" == "MSG-U4F6"$'\n'"rc=1" ]] && pass "${path#/nonexistent-home/} is refused under MSG-U4F6" \
        || fail "${path}: expected MSG-U4F6 and rc=1, got $(_san "${out}")"
done

finish
