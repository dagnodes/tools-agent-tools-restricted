#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/operator-resolve.sh
# Unit test for the operator resolver in operator.lib.sh -- the shared source the handback helpers use to decide
# which operator owns an agent-written path. Pins the two security-critical functions against a /tmp fixture tree
# via the AI_TOOLS_OPERATOR_CONF + AI_TOOLS_ALLOWLIST root-only test hooks: ai_tools_operator__is_covered_by_allowlist
# (allow/exclude/nested matching, and the shared allowlist grammar -- an allow entry carrying an end-of-line comment
# or quotes covers its path, and an exclusion carrying a comment still excludes, since a resolver that read those lines
# differently from the launch wrapper would restore ownership on an excluded path the wrapper refuses)
# and ai_tools_operator__resolve_owner (a covered path resolves to the operator and exposes the owner's allowlist;
# an excluded or out-of-list path resolves to no owner, so the helpers leave it untouched). The arrays the resolver
# publishes are held to the winning operator's registry over two operators, the projects user and a name
# without an account, in each order. A tie-break between two real accounts needs a second operator account
# and is not exercised by the suite. Run as root via sudo (the harness derives the projects user from SUDO_USER).
#
# ai_tools_operator__resolve_owner is exercised in a child shell: it assigns PROJECTS_USER/HOME/GROUP/UID,
# which the harness pins readonly, so it must run where those are not yet frozen.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly LIB="/usr/local/lib/ai-tools/operator.lib.sh"
section "operator resolver (unit)"

if [[ ! -r "${LIB}" ]]; then
    skip "operator resolver" "library not readable at ${LIB}"; finish; exit
fi

mktestdir
mkdir -p "${TESTDIR}"/proj/sub "${TESTDIR}"/proj/secret "${TESTDIR}"/proj/vendor "${TESTDIR}"/other \
         "${TESTDIR}"/noted "${TESTDIR}/quoted dir" "${TESTDIR}"/disabled
allow="${TESTDIR}/project-registry"
# The format marker, and one of each shape the shared grammar accepts: an allow entry with an end-of-line comment,
# a quoted allow entry, an exclusion carrying a comment, and a disabled project.
printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${TESTDIR}/proj" "! ${TESTDIR}/proj/secret" \
              "! ${TESTDIR}/proj/vendor   # excluded" \
              "@ ${TESTDIR}/noted   # why" \
              "@ \"${TESTDIR}/quoted dir\"" "% ${TESTDIR}/disabled" > "${allow}"
conf="${TESTDIR}/operator.conf"
printf 'OPERATORS="%s"\n' "${PROJECTS_USER}" > "${conf}"
export AI_TOOLS_OPERATOR_CONF="${conf}" AI_TOOLS_ALLOWLIST="${allow}"

# ── ai_tools_operator__is_covered_by_allowlist is pure (no global writes), so source the lib and call it here. ──
# shellcheck source=/dev/null
source "${LIB}"
covers() { ai_tools_operator__is_covered_by_allowlist "${allow}" "$1"; }
covers "${TESTDIR}/proj"        && pass "covers: allowed project root"          || fail "covers: allowed root"
covers "${TESTDIR}/proj/sub"    && pass "covers: file under an allowed project" || fail "covers: nested path"
covers "${TESTDIR}/proj/secret" && fail "covers: excluded path matched"         || pass "covers: '!'-excluded path is not covered"
covers "${TESTDIR}/other"       && fail "covers: unlisted path matched"         || pass "covers: unlisted path is not covered"
# The shared grammar: what the launch wrapper reads as an entry, the resolver reads as the same entry.
covers "${TESTDIR}/noted"         && pass "covers: allow entry with an end-of-line comment covers its path" \
                                  || fail "covers: commented allow entry was dropped"
covers "${TESTDIR}/quoted dir/x"  && pass "covers: quoted allow entry covers its path" \
                                  || fail "covers: quoted allow entry was dropped"
covers "${TESTDIR}/proj/vendor/x" && fail "covers: exclusion with a comment was ignored (subtree read as covered)" \
                                  || pass "covers: exclusion with an end-of-line comment still excludes"
covers "${TESTDIR}/disabled/x"    && fail "covers: a path under a disabled project was covered" \
                                  || pass "covers: a '%' line disables its project"
# A registry the grammar refuses does not cover any path, the control being the same file before the bad line is
# appended.
cp "${allow}" "${TESTDIR}/invalid"; printf '%s\n' "@ relative/entry" >> "${TESTDIR}/invalid"
mkdir -p "${TESTDIR}/refused"; mv "${TESTDIR}/invalid" "${TESTDIR}/refused/project-registry"
ai_tools_operator__is_covered_by_allowlist "${TESTDIR}/refused/project-registry" "${TESTDIR}/proj/sub" 2>/dev/null \
    && fail "covers: a registry with a refused line covered a path" \
    || pass "covers: a registry with a refused line covers no path"

# ── The arrays a call names: the ones the answer was made from where the path is covered, empty otherwise. ──
# list_items <item>...: the items on one line, each %q-quoted, so two arrays compare as text whatever a path holds.
list_items() { (( $# == 0 )) || printf '%q ' "$@"; }
expected_directories="$(list_items "${TESTDIR}/proj" "${TESTDIR}/noted" "${TESTDIR}/quoted dir")"
expected_exclusions="$(list_items "${TESTDIR}/proj/secret" "${TESTDIR}/proj/vendor" "${TESTDIR}/disabled")"
# covers_with_arrays <file> <path>: the call with both arrays holding an entry, its status in `covered_rc`.
covers_with_arrays() {
    named_directories=("${TESTDIR}/earlier") named_exclusions=("${TESTDIR}/earlier/excluded") covered_rc=0
    ai_tools_operator__is_covered_by_allowlist "$1" "$2" named_directories named_exclusions 2>/dev/null || covered_rc=$?
    named_state="rc=${covered_rc} directories=$(list_items "${named_directories[@]}") exclusions=$(list_items "${named_exclusions[@]}")"
}
covers_with_arrays "${allow}" "${TESTDIR}/proj/sub"
rc=0; [[ "${named_state}" == "rc=0 directories=${expected_directories} exclusions=${expected_exclusions}" ]] || rc=1
report_row "covers: a covered path leaves its registry's directories and exclusions in the named arrays" "${rc}" "${named_state}"
while IFS='|' read -r what file path; do
    covers_with_arrays "${file}" "${path}"
    rc=0; [[ "${named_state}" == "rc=1 directories= exclusions=" ]] || rc=1
    report_row "covers: ${what} leaves both named arrays empty" "${rc}" "${named_state}"
done <<EOF
an excluded path|${allow}|${TESTDIR}/proj/secret
an unlisted path|${allow}|${TESTDIR}/other
a refused registry|${TESTDIR}/refused/project-registry|${TESTDIR}/proj/sub
an absent registry|${TESTDIR}/absent/project-registry|${TESTDIR}/proj/sub
EOF
# The return ahead of the read, in a subshell where the loader is not defined.
named_state="$(unset -f ai_tools_conf__load_allowlist
    covers_with_arrays "${allow}" "${TESTDIR}/proj/sub"; printf '%s' "${named_state}")"
rc=0; [[ "${named_state}" == "rc=1 directories= exclusions=" ]] || rc=1
report_row "covers: a library without the loader leaves both named arrays empty" "${rc}" "${named_state}"

# ── ai_tools_operator__resolve_owner in a child shell: echo "<rc> <user> <allowlist>". ──
resolve_out() {
    RP="$1" LIBP="${LIB}" bash -c '
        source "${LIBP}"
        if ai_tools_operator__resolve_owner "${RP}"; then
            printf "0 %s %s\n" "${PROJECTS_USER}" "${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}"
        else
            printf "1 - -\n"
        fi'
}

read -r rc user al <<< "$(resolve_out "${TESTDIR}/proj/sub")"
if [[ "${rc}" == 0 && "${user}" == "${PROJECTS_USER}" && "${al}" == "${allow}" ]]; then
    pass "resolve_owner: covered path resolves to the operator and exposes the owner's allowlist"
else
    fail "resolve_owner: covered path gave rc=${rc} user=${user} allowlist=${al}"
fi

read -r rc _ _ <<< "$(resolve_out "${TESTDIR}/proj/secret")"
[[ "${rc}" == 1 ]] && pass "resolve_owner: excluded path resolves to no owner" \
                   || fail "resolve_owner: excluded path resolved (rc=${rc})"

read -r rc _ _ <<< "$(resolve_out "${TESTDIR}/other")"
[[ "${rc}" == 1 ]] && pass "resolve_owner: unlisted path resolves to no owner" \
                   || fail "resolve_owner: unlisted path resolved (rc=${rc})"

# The consequence of the grammar, seen from the handback's side: a project registered with a comment resolves to its
# operator, and a commented '!' line resolves to no owner.
read -r rc user _ <<< "$(resolve_out "${TESTDIR}/noted/file")"
[[ "${rc}" == 0 && "${user}" == "${PROJECTS_USER}" ]] \
    && pass "resolve_owner: a path under a commented allow entry resolves to the operator" \
    || fail "resolve_owner: commented allow entry gave rc=${rc} user=${user}"
read -r rc _ _ <<< "$(resolve_out "${TESTDIR}/proj/vendor/file")"
[[ "${rc}" == 1 ]] && pass "resolve_owner: a path under a commented exclusion resolves to no owner" \
                   || fail "resolve_owner: commented exclusion was ignored (rc=${rc})"

# ── The arrays resolve_owner publishes. ── list_resolved_owner_states <path>...: resolve each path in one child shell
# under strict mode and print a line for each, `<rc>|<user>|<registry>|<directories>|<exclusions>`. With SECOND_ALLOW
# set, the registry path of every operator is a fixture's, the projects user's or the other name's, since
# AI_TOOLS_ALLOWLIST moves the first operator's alone.
list_resolved_owner_states() {
    LIBP="${LIB}" FIRST_USER="${PROJECTS_USER}" FIRST_ALLOW="${allow}" bash -c '
        set -euo pipefail
        source "${LIBP}"
        if [[ -n "${SECOND_ALLOW:-}" ]]; then
            ai_tools_operator__get_allowlist_path() {
                if [[ "$1" == "${FIRST_USER}" ]]; then printf "%s" "${FIRST_ALLOW}"; else printf "%s" "${SECOND_ALLOW}"; fi
            }
        fi
        list_items() { (( $# == 0 )) || printf "%q " "$@"; }
        for path in "$@"; do
            rc=0; ai_tools_operator__resolve_owner "${path}" || rc=$?
            printf "%s|%s|%s|%s|%s\n" "${rc}" "${PROJECTS_USER}" "${AI_TOOLS_OPERATOR__RESOLVED_ALLOWLIST}" \
                "$(list_items "${AI_TOOLS_OPERATOR__RESOLVED_ALLOWED_DIRECTORIES[@]}")" \
                "$(list_items "${AI_TOOLS_OPERATOR__RESOLVED_EXCLUSION_PATTERNS[@]}")"
        done' _ "$@" 2>&1
}

# One shell, four resolves: a covered path before and after an excluded one, so an array left from an earlier resolve,
# or appended to, is read as such.
covered_line="0|${PROJECTS_USER}|${allow}|${expected_directories}|${expected_exclusions}"
observed="$(list_resolved_owner_states "${TESTDIR}/proj/sub" "${TESTDIR}/proj/secret" "${TESTDIR}/proj/sub" "${TESTDIR}/other")" || true
expected="${covered_line}"$'\n1||||\n'"${covered_line}"$'\n1||||'
rc=0; [[ "${observed}" == "${expected}" ]] || rc=1
report_row "resolve_owner: a covered path publishes its registry's arrays, and a path without an owner leaves both empty" \
    "${rc}" "${observed}"

# Two operators whose registries each cover the path and each hold a directory and an exclusion the other does not.
# The path is the projects user's on disk, so that user wins the tie-break in either order: listed first it wins
# over a registry read later, and listed second over the first candidate.
other_operator="ai-tools-test-no-account"
other_allow="${TESTDIR}/other-registry/project-registry"
mkdir -p "${TESTDIR}/shared/sub" "${TESTDIR}/other-registry" "${TESTDIR}/only-first" "${TESTDIR}/only-other"
chown -R "${PROJECTS_USER}:" "${TESTDIR}/shared"
first_allow="${TESTDIR}/first-registry"
printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${TESTDIR}/shared" "@ ${TESTDIR}/only-first" \
              "! ${TESTDIR}/shared/first-excluded" > "${first_allow}"
printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${TESTDIR}/only-other" "@ ${TESTDIR}/shared" \
              "! ${TESTDIR}/shared/other-excluded" > "${other_allow}"
first_line="0|${PROJECTS_USER}|${first_allow}|$(list_items "${TESTDIR}/shared" "${TESTDIR}/only-first")|$(list_items "${TESTDIR}/shared/first-excluded")"
if getent passwd "${other_operator}" >/dev/null; then
    fail "resolve_owner: the host has an account ${other_operator}, so the two-operator rows do not run"
else
    # The control: the other registry covers the path on its own, so it is a candidate in both orders.
    rc=0; ai_tools_operator__is_covered_by_allowlist "${other_allow}" "${TESTDIR}/shared/sub" || rc=$?
    report_row "resolve_owner: the other operator's registry covers the shared path (control)" "${rc}"
    for order in "${PROJECTS_USER} ${other_operator}" "${other_operator} ${PROJECTS_USER}"; do
        [[ "${order}" == "${PROJECTS_USER} "* ]] && where="listed first" || where="listed second"
        printf 'OPERATORS="%s"\n' "${order}" > "${conf}"
        observed="$(allow="${first_allow}"; export SECOND_ALLOW="${other_allow}"; list_resolved_owner_states "${TESTDIR}/shared/sub")" || true
        rc=0; [[ "${observed}" == "${first_line}" ]] || rc=1
        report_row "resolve_owner: the arrays are the winning operator's where another registry covers the path, the winner ${where}" \
            "${rc}" "${observed}"
    done
fi

finish
