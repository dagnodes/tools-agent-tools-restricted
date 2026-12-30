#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/secret-patterns.sh
# Unit test for the shared secret-name classifier (secret-patterns.lib.sh), the single loader and matcher every helper
# that changes a tree sources. Pins the SHIPPED set's behaviour hermetically: it sources the deployed library, forces
# the shipped set through the loader with an absent file (independent of the operator's live secret-patterns config),
# then asserts the security-critical properties -- credential names match, matching is case-insensitive,
# and environment/name-anchored .NET configs match while plain configs and build artifacts the toolchain must read
# do NOT (a false positive quarantines a build input and breaks the build). It then drives the loader through each file
# it refuses and the classifier through the '!' exemptions, and holds the installed /usr/share/ai-tools/secret-patterns
# to the library's set. Run as root via sudo (the suite contract); does not need privilege of its own.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

readonly LIB="/usr/local/lib/ai-tools/secret-patterns.lib.sh"
readonly CONF_LIB="${LIB%/*}/conf.lib.sh"
readonly SHIPPED_PATTERNS_FILE="/usr/share/ai-tools/secret-patterns"
section "secret classifier: shared matcher defaults (unit)"

if [[ ! -r "${LIB}" ]]; then
    skip "secret classifier" "library not readable at ${LIB}"; finish; exit
fi
# shellcheck source=/dev/null
if ! source "${CONF_LIB}" || ! source "${LIB}"; then
    skip "secret classifier" "could not source ${CONF_LIB} and ${LIB}"; finish; exit
fi

# force_shipped_set: load the SHIPPED set through the loader, with the file pointed at a path that does not exist,
# so no case reads the operator's own secret-patterns.
force_shipped_set() {
    AI_TOOLS_SECRET_PATTERNS_FILE="/nonexistent/secret-patterns"
    ai_tools_secret_patterns__load
    unset AI_TOOLS_SECRET_PATTERNS_FILE
}
force_shipped_set
shipped_pattern_count="${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]}"
if (( shipped_pattern_count > 0 )) && [[ -z "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}" ]]; then
    pass "an absent file loads the shipped set (${shipped_pattern_count} patterns) at status 0"
else
    fail "the shipped set did not load: ${shipped_pattern_count} patterns, refusal '${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}'"
fi

# is_secret <name>: classify <name> as the basename of a path under a directory no exemption covers.
is_secret() { ai_tools_secret_patterns__is_secret_path "/srv/project/$1"; }

# (1) Credential names are classified as secrets.
secret_ok=true
for n in .env .env.local id_rsa id_ed25519 authorized_keys server.key cert.pem backup.p12 \
         store.jks kubeconfig .pgpass .npmrc .netrc .git-credentials secrets credentials; do
    is_secret "${n}" || { fail "should classify as secret: ${n}"; secret_ok=false; }
done
${secret_ok} && pass "credential names are classified as secrets"

# (2) Matching is case-insensitive (a single stem covers its case variants).
case_ok=true
for n in .ENV ID_RSA Server.KEY CERT.PEM KubeConfig; do
    is_secret "${n}" || { fail "should match case-insensitively: ${n}"; case_ok=false; }
done
${case_ok} && pass "matching is case-insensitive"

# (3) Environment/name-anchored .NET configs ARE secrets.
dotnet_ok=true
for n in appsettings.Production.json appsettings.Development.json web.Release.config \
         App.Staging.config connectionstrings.dev.json CommonSettings.PROD.json; do
    is_secret "${n}" || { fail "anchored .NET secret should match: ${n}"; dotnet_ok=false; }
done
${dotnet_ok} && pass "environment/name-anchored .NET configs are classified as secrets"

# (4) Plain configs and build artifacts the toolchain must read are NOT secrets. The default
#     set is deliberately anchored, not a broad *.*.json / *.*.config catch-all, so these
#     stay readable; a false positive here breaks builds.
build_ok=true
for n in appsettings.json web.config MyApp.deps.json MyApp.runtimeconfig.json \
         project.assets.json MyApp.dll.config package.json tsconfig.json README.md Makefile; do
    if is_secret "${n}"; then
        fail "build artifact / innocuous file wrongly quarantined: ${n}"; build_ok=false
    fi
done
${build_ok} && pass "plain configs and build artifacts are NOT quarantined"

# (5) The seeded config file leaves classification unchanged. `ai-tools-admin operators add` writes that file
# at enrolment, before the operator has decided anything, so what it writes must parse to an empty set and leave
# the built-in baseline in force -- a seed that parsed to even one pattern would REPLACE the baseline and silently stop
# quarantining every name it dropped.
if declare -F ai_tools_conf__get_secret_patterns_seed >/dev/null 2>&1; then
    seed_file="$(mktemp)"
    ai_tools_conf__get_secret_patterns_seed > "${seed_file}"
    AI_TOOLS_SECRET_PATTERNS_FILE="${seed_file}" ai_tools_secret_patterns__load
    if [[ "${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]}" -eq "${shipped_pattern_count}" ]] && is_secret .env; then
        pass "the seeded config parses to no pattern, so the baseline stays in force"
    else
        fail "the seeded config changed the loaded pattern set (${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]} patterns)"
    fi
    # The one claim the seeded header must always carry, asserted by the grep that follows it: an operator's pattern
    # REPLACES the baseline rather than adding to it, so a file holding one name classifies on that name alone.
    if grep -qi 'REPLACES the built-in baseline' "${seed_file}"; then
        pass "the seeded header states that a pattern replaces the baseline"
    else
        fail "the seeded header does not state the replace rule: $(cat "${seed_file}")"
    fi
    rm -f "${seed_file}"
    # Restore the shipped set for the next case, which the operator-file load overwrote.
    force_shipped_set
else
    skip "seeded secret-patterns config" "conf.lib.sh defines no seed function"
fi

# (6) The drift report, which the launch wrapper logs once per session. What it exists to catch is a file written once
# and never re-read: because an operator's set REPLACES the baseline, such a file keeps this host on the patterns it
# listed then and drops every one added upstream since. So the assertions are about the two silent directions -- no file
# and an empty file must read as agreement (the baseline is in force, and a host that has decided nothing should not be
# nagged), while a real file must name what it DROPS, that being the half that stops quarantining anything.
if declare -F ai_tools_secret_patterns__format_drift >/dev/null 2>&1; then
    # The preceding cases need no fixture on disk; this section is the first here that does, so it creates the testdir
    # the harness tears down.
    mktestdir
    _drift_file="${TESTDIR}/drift-patterns"

    # shellcheck disable=SC2034  # read by ai_tools_secret_patterns__load in the sourced library
    AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-such-file"
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    if ! out="$(ai_tools_secret_patterns__format_drift)" && [[ -z "${out}" ]]; then
        pass "a missing config reports no drift (the baseline is what is in force)"
    else
        fail "a missing config reported drift: ${out}"
    fi

    printf '# only comments and blanks\n\n' > "${_drift_file}"
    # shellcheck disable=SC2034  # read by ai_tools_secret_patterns__load in the sourced library
    AI_TOOLS_SECRET_PATTERNS_FILE="${_drift_file}"
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    if ! out="$(ai_tools_secret_patterns__format_drift)" && [[ -z "${out}" ]]; then
        pass "a config that parses empty reports no drift (the loader fell back to the baseline)"
    else
        fail "an empty config reported drift: ${out}"
    fi

    # A copy of the baseline, reordered and with one line repeated: the same SET, so the report must stay silent.
    # Ordering is not a difference, and a host that mirrored the baseline into its own file should not be told it
    # diverged.
    printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}" | LC_ALL=C sort -r > "${_drift_file}"
    printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[0]}" >> "${_drift_file}"
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    if ! out="$(ai_tools_secret_patterns__format_drift)" && [[ -z "${out}" ]]; then
        pass "a reordered, duplicated copy of the baseline reports no drift (compared as a set)"
    else
        fail "a set-identical config reported drift: ${out}"
    fi

    # The real case, driven as ONE pattern in and one out, so both lists are named in full and the assertion
    # does not depend on where a name falls against the cap. The dropped half is the one an operator acts
    # on: that pattern is a credential name this host stopped quarantining.
    printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}" | grep -vxF '*.pem' > "${_drift_file}"
    printf '*.asc\n' >> "${_drift_file}"
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    out="$(ai_tools_secret_patterns__format_drift)" || true
    if [[ "${out}" == *"${_drift_file}"* ]] \
       && [[ "${out}" == *"adds 1 (*.asc)"* ]] \
       && [[ "${out}" == *"drops 1 (*.pem)"* ]]; then
        pass "a config that differs by one pattern names the file, the addition, and the drop"
    else
        fail "the drift report did not name the file, the addition, or the dropped pattern: ${out}"
    fi

    # A wide difference stays ONE line: the report is read at a glance in the journal, and the file itself is
    # where the whole set is read. Driven with a config that keeps two patterns, so the dropped list runs well past
    # the cap.
    printf '.env\n*.asc\n' > "${_drift_file}"
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    out="$(ai_tools_secret_patterns__format_drift)" || true
    if [[ "$(printf '%s' "${out}" | wc -l)" -eq 0 ]] && [[ "${out}" == *"more)"* ]]; then
        pass "the report stays one line, capping the list it prints"
    else
        fail "the drift report is not a single capped line: ${out}"
    fi

    rm -f "${_drift_file}"
    unset AI_TOOLS_SECRET_PATTERNS_FILE
    force_shipped_set
else
    skip "secret-pattern drift report" "the library defines no ai_tools_secret_patterns__format_drift"
fi

# (7) The classifier restores the caller's nocasematch setting (it flips it on internally). Each setting is driven,
# since the path match turns the option off where the basename match turned it on.
shopt -u nocasematch
is_secret .env >/dev/null || true
if ! shopt -q nocasematch; then
    pass "classifier restores the caller's nocasematch state (off)"
else
    fail "classifier left nocasematch enabled -- leaks case-insensitive matching to the caller"
fi
shopt -s nocasematch
is_secret .env >/dev/null || true
if shopt -q nocasematch; then
    pass "classifier restores the caller's nocasematch state (on)"
else
    fail "classifier left nocasematch disabled where the caller had it on"
fi
shopt -u nocasematch

# (8) A configured file that is PRESENT and the loader refuses to read is a third state, apart from absent and empty:
# the loader returns 1 under its code with no set in force, so the classifier refuses every path and a helper that reads
# either refuses. The suite is root, which DAC lets read a file of any mode; the states a root reader meets are
# a directory, a dangling symlink and a FIFO, which the `-f` check refuses before an open that would block. Absent
# and empty stay status 0, which is what keeps a fresh enrolment
# walking.
[[ -n "${TESTDIR:-}" ]] || mktestdir
# refused_case <label> <code> <path> -- drive the loader at <path>, expect status 1, <code>, the refusal naming
# the file, no set published, and the classifier refusing a path the shipped set names (status 3) -- so a caller
# that ignores the load's status still refuses.
refused_case() {
    local label="$1" code="$2" path="$3" rc=0 err classify_rc=0
    AI_TOOLS_SECRET_PATTERNS_FILE="${path}"
    # Run in this shell, not a `$(...)`: the loader publishes its result in variables a subshell would lose.
    ai_tools_secret_patterns__load 2>"${TESTDIR}/loader-err" >/dev/null || rc=$?
    err="$(cat "${TESTDIR}/loader-err")"
    is_secret .env || classify_rc=$?
    if (( rc == 1 && classify_rc == 3 )) && [[ "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}" == *"${path}"* ]] \
            && (( ${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]} == 0 && ${#AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[@]} == 0 )); then
        pass "${label}: the loader returns 1 with no set in force, and the classifier refuses"
    else
        fail "${label}: rc=${rc} classify=${classify_rc} refusal='${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}' patterns=${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]} exemptions=${#AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[@]} (want 1, 3, the path, 0, 0)"
    fi
    assert_msg "${code}" "${err}" "${label}: the loader names the file under ${code}"
}
unreadable_case() { refused_case "$1" MSG-S4T9 "$2"; }
mkdir -p "${TESTDIR}/patterns-dir"
unreadable_case "a directory at the path" "${TESTDIR}/patterns-dir"
ln -s "${TESTDIR}/no-such-target" "${TESTDIR}/patterns-dangling"
unreadable_case "a dangling symlink at the path" "${TESTDIR}/patterns-dangling"
if mkfifo "${TESTDIR}/patterns-fifo" 2>/dev/null; then
    unreadable_case "a FIFO at the path" "${TESTDIR}/patterns-fifo"
else
    skip "a FIFO at the path" "mkfifo failed in ${TESTDIR}"
fi
# The two readable states stay status 0: absent and empty load the baseline, a real file loads its own patterns.
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-such-file"
if ai_tools_secret_patterns__load 2>/dev/null && [[ -z "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}" ]] \
        && (( ${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]} == shipped_pattern_count )); then
    pass "an absent file loads the shipped set at status 0"
else
    fail "an absent file: rc=$? refusal='${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}' patterns=${#AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]}"
fi
printf 'only-this\n' > "${TESTDIR}/patterns-one"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-one"
if ai_tools_secret_patterns__load 2>/dev/null && [[ "${AI_TOOLS_SECRET_PATTERNS__PATTERNS[*]}" == only-this ]]; then
    pass "a readable file loads its own patterns at status 0"
else
    fail "a readable file: patterns='${AI_TOOLS_SECRET_PATTERNS__PATTERNS[*]}' (want only-this)"
fi
# Whether the shipped set is in force decides the remedy ai-tools-secrets prints for a '!' line: over a file
# without a line of its own, that line alone would replace the whole set, which the loader then refuses.
if declare -F ai_tools_secret_patterns__is_shipped_set_in_force >/dev/null 2>&1; then
    printf '# a seeded header\n\n' > "${TESTDIR}/patterns-header"
    shipped_readings=""
    for shipped_file in no-such-file patterns-header patterns-one patterns-dir; do
        AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/${shipped_file}"
        ai_tools_secret_patterns__load >/dev/null 2>&1 || true
        if ai_tools_secret_patterns__is_shipped_set_in_force; then
            shipped_readings+="${shipped_file}=yes "
        else
            shipped_readings+="${shipped_file}=no "
        fi
    done
    if [[ "${shipped_readings}" == "no-such-file=yes patterns-header=yes patterns-one=no patterns-dir=no " ]]; then
        pass "the shipped set reads in force over an absent file and a header alone, not over a pattern or a refused file"
    else
        fail "shipped set in force: ${shipped_readings}"
    fi
fi
# The drift report names an unreadable file, since the baseline is then in force for the operator's sessions while their
# helpers refuse -- the one state the wrapper's journal line would otherwise read as silent agreement.
if declare -F ai_tools_secret_patterns__format_drift >/dev/null 2>&1; then
    AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir"; _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=""
    if out="$(ai_tools_secret_patterns__format_drift 2>/dev/null)" && [[ "${out}" == *"cannot be read"* ]]; then
        pass "the drift report names an unreadable file at status 0"
    else
        fail "the drift report over an unreadable file: '${out}'"
    fi
fi

# (9) A file the loader refuses for a '!' line, or for holding '!' lines alone, is refused WHOLE: status 1, the line's
# code, and no set in force, none of the file's lines published, the valid ones included. Each row has a valid control
# beside it, so a refusal is the line's and not the fixture's.
printf '.env.local\n! /srv/control\n!"/srv/a b" # why\n' > "${TESTDIR}/patterns-valid"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-valid"
if ai_tools_secret_patterns__load 2>/dev/null && [[ "${AI_TOOLS_SECRET_PATTERNS__PATTERNS[*]}" == .env.local ]] \
        && [[ "${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}" == "/srv/control /srv/a b" ]]; then
    pass "a valid file loads its pattern and its '!' lines, one quoted with an end-of-line comment, at status 0"
else
    fail "the valid control: patterns='${AI_TOOLS_SECRET_PATTERNS__PATTERNS[*]}' exemptions='${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}'"
fi
line_case() {  # <label> <code> <line> -- a valid pattern and '!' line, then <line>
    printf '.env.local\n!/srv/control\n%s\n' "$3" > "${TESTDIR}/patterns-line"
    refused_case "$1" "$2" "${TESTDIR}/patterns-line"
}
line_case "a relative '!' line" MSG-R2N8 '!node_modules'
line_case "an empty '!' line" MSG-R2N8 '!'
line_case "a '!' line with an unmatched quote" MSG-R2N8 '!"/srv/a b'
line_case "a '!' line with text after the closing quote" MSG-R2N8 '!"/srv/a" b'
line_case "a '!' line holding a control byte" MSG-R2N8 $'!/srv/a\tb'
if grep -qF 'write the absolute path: !/path/to/' <<<"$(cat "${TESTDIR}/loader-err")"; then
    fail "a control-byte refusal named the absolute-path remedy"
fi
printf '.env.local\n!/srv/a\0b\n' > "${TESTDIR}/patterns-nul"
refused_case "a '!' line holding a NUL byte" MSG-R2N8 "${TESTDIR}/patterns-nul"
printf '!/srv/control\n# a comment\n\n!/srv/other\n' > "${TESTDIR}/patterns-only"
refused_case "a file of '!' lines and no pattern" MSG-J7A5 "${TESTDIR}/patterns-only"
line_case "a relative '!' line, named by its number" MSG-R2N8 '!relative/path'
if grep -qF "line 3" <<<"$(cat "${TESTDIR}/loader-err")" \
        && grep -qF 'write the absolute path: !/path/to/' <<<"$(cat "${TESTDIR}/loader-err")"; then
    pass "a refused '!' line is named by its line number, with the absolute-path remedy"
else
    fail "a refused '!' line: $(cat "${TESTDIR}/loader-err")"
fi

# (10) A glob-free '!' line is resolved once, through a symbolic link only where the sandbox account can neither remove,
# replace nor move it (ai_tools_conf__resolve_exclusion_path). The control is a link in this 0755 testdir
# under the sticky /tmp, which resolves; the same link in a directory with group write and no sticky bit refuses
# the file.
mkdir -p "${TESTDIR}/real/vendor" "${TESTDIR}/shared"
chmod 0755 "${TESTDIR}/real" "${TESTDIR}/real/vendor"
chmod 0775 "${TESTDIR}/shared"
ln -s "${TESTDIR}/real" "${TESTDIR}/held-link"
ln -s "${TESTDIR}/real" "${TESTDIR}/shared/link"
printf '.env\n!%s/held-link/vendor\n' "${TESTDIR}" > "${TESTDIR}/patterns-held"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-held"
if ai_tools_secret_patterns__load 2>/dev/null \
        && [[ "${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}" == "${TESTDIR}/real/vendor" ]] \
        && ! ai_tools_secret_patterns__is_secret_path "${TESTDIR}/real/vendor/.env" \
        && ai_tools_secret_patterns__is_secret_path "${TESTDIR}/held-link/vendor/.env"; then
    pass "a '!' line through a link the sandbox account cannot change matches by its real path alone"
else
    fail "a held link: exemptions='${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}'"
fi
printf '.env\n!%s/shared/link/vendor\n' "${TESTDIR}" > "${TESTDIR}/patterns-shared"
refused_case "a '!' line through a link the sandbox account can change" MSG-W2N2 "${TESTDIR}/patterns-shared"
if grep -qF "${TESTDIR}/shared/link" <<<"$(cat "${TESTDIR}/loader-err")"; then
    pass "the link refusal names the link"
else
    fail "the link refusal does not name the link: $(cat "${TESTDIR}/loader-err")"
fi

# (10b) A glob-free '!' line through a held link whose real path holds a glob character covers that directory alone:
# the resolved path is matched literally, so a sibling the characters would match as a pattern stays secret.
mkdir -p "${TESTDIR}/real[x]" "${TESTDIR}/realx"; chmod 0755 "${TESTDIR}/real[x]" "${TESTDIR}/realx"
ln -s "${TESTDIR}/real[x]" "${TESTDIR}/held-bracket"
printf '.env\n!%s/held-bracket\n' "${TESTDIR}" > "${TESTDIR}/patterns-bracket"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-bracket"
if ai_tools_secret_patterns__load 2>/dev/null && ! ai_tools_secret_patterns__is_secret_path "${TESTDIR}/real[x]/.env" \
        && ai_tools_secret_patterns__is_secret_path "${TESTDIR}/realx/.env"; then
    pass "a '!' line resolved to a real path holding '[' covers that path, and not the sibling '[x]' would match"
else
    fail "a resolved path holding '[': exemptions='${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}'"
fi

# A real path holding bash's extended pattern syntax as well: `[[ == ]]` reads `@(alpha|beta)` as a pattern whatever
# extglob is set to, so the exemption is matched as a path, and the names the pattern would match stay secret.
ext_real="${TESTDIR}/@(alpha|beta)/literal[x]"
mkdir -p "${ext_real}" "${TESTDIR}/alpha/literal[x]" "${TESTDIR}/alpha/literalx"
find "${TESTDIR}/@(alpha|beta)" "${TESTDIR}/alpha" -type d -exec chmod 0755 {} +
ln -s "${ext_real}" "${TESTDIR}/held-extglob"
printf '.env\n!%s/held-extglob\n' "${TESTDIR}" > "${TESTDIR}/patterns-extglob"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-extglob"
if ai_tools_secret_patterns__load 2>/dev/null && ! ai_tools_secret_patterns__is_secret_path "${ext_real}/.env" \
        && ai_tools_secret_patterns__is_secret_path "${TESTDIR}/alpha/literal[x]/.env" \
        && ai_tools_secret_patterns__is_secret_path "${TESTDIR}/alpha/literalx/.env"; then
    pass "a '!' line resolved to a real path holding '@(alpha|beta)' and '[' covers that path alone"
else
    fail "a resolved path holding extended pattern syntax: exemptions='${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}' kinds='${AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS[*]-}'"
fi

# (10c) Each directory on the way to a link is checked by its whole path: a directory whose name ends in a space
# does not stand in for another one. The first link sits under a held path that spells, after its space, the absolute
# path of a group-writable directory holding the second link; that directory is refused. The same directory at 0755 is
# the control.
spaced="${TESTDIR}/a ${TESTDIR}/w"; writable="${TESTDIR}/w"
mkdir -p "${spaced}" "${writable}" "${TESTDIR}/real/vendor"
find "${TESTDIR}/a " -type d -exec chmod 0755 {} +
ln -s "${writable}/l2" "${spaced}/l1"; ln -s "${TESTDIR}/real" "${writable}/l2"
printf '.env\n!"%s/l1/vendor"\n' "${spaced}" > "${TESTDIR}/patterns-spaced"
chmod 0775 "${writable}"
refused_case "a link under a group-writable directory a spaced path names" MSG-W2N2 "${TESTDIR}/patterns-spaced"
chmod 0755 "${writable}"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-spaced"
if ai_tools_secret_patterns__load 2>/dev/null \
        && [[ "${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}" == "${TESTDIR}/real/vendor" ]]; then
    pass "control: the same links with the directory at 0755 resolve to the real path"
else
    fail "control: the spaced links at 0755: rc=$? exemptions='${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[*]-}'"
fi

# (11) What an exemption covers: its path and every path under it, matched case-sensitively; a glob's '*' spans '/'.
# A sibling, a secret-named path outside every exemption, and the same name in another case stay secret.
printf '.env\n*.pem\n!/srv/app/config\n!/*/node_modules\n' > "${TESTDIR}/patterns-match"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-match"
ai_tools_secret_patterns__load 2>/dev/null || fail "the match fixture did not load"
match_ok=true
for exempt in /srv/app/config/.env /srv/app/config/deep/server.pem /srv/app/node_modules/x/.env \
              /home/op/src/web/node_modules/@scope/pkg/cert.pem; do
    if ai_tools_secret_patterns__is_secret_path "${exempt}"; then fail "exempt path classified secret: ${exempt}"; match_ok=false; fi
done
for sealed in /srv/app/.env /srv/app/configuration/.env /srv/app/Config/.env /srv/app/NODE_MODULES/.env \
              /srv/app/config.pem /srv/other/config/.env; do
    ai_tools_secret_patterns__is_secret_path "${sealed}" || { fail "secret path outside every exemption read as exempt: ${sealed}"; match_ok=false; }
done
${match_ok} && pass "an exemption covers its path and what is under it, case-sensitively; a glob spans '/'"

# (12) A match the library could not make is returned as the finder's status, not as "not secret". The finder is stubbed
# to fail with the status a library without the glob predicate returns, over a path only the glob exemption of the (11)
# set covers; an exemption of a kind the loader does not write fails the same way.
rc=0
( ai_tools_conf__find_covering_path() { return 2; }
  ai_tools_secret_patterns__is_secret_path /srv/app/node_modules/x/.env ) || rc=$?
if (( rc == 2 )); then
    pass "the finder's failure status is returned as it is"
else
    fail "a failed finder: rc=${rc} (want 2)"
fi
rc=0
( AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS[0]=unknown
  ai_tools_secret_patterns__is_secret_path /srv/app/config/.env ) || rc=$?
if (( rc == 2 )); then
    pass "an exemption of a kind the loader does not write fails the match"
else
    fail "an exemption of an unknown kind: rc=${rc} (want 2)"
fi
# A shell without the conf.lib.sh functions a '!' line is read with refuses the load under its own code.
rc=0
err="$( unset -f ai_tools_conf__parse_exclusion_line
        AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-valid" ai_tools_secret_patterns__load 2>&1 >/dev/null )" || rc=$?
if (( rc == 1 )); then
    pass "a load without conf.lib.sh's '!' line parser returns 1"
else
    fail "a load without the parser: rc=${rc}"
fi
assert_msg MSG-X6V8 "${err}" "a load without conf.lib.sh names the library under its code"


# (13) The shipped set's two '!' lines exempt the package trees a registry publishes: a name the patterns match
# under a node_modules directory or a venv's site-packages is not secret, wherever the tree sits. A venv's root, a JS
# monorepo's packages and a __pycache__ outside site-packages are not covered, and stay secret-named.
force_shipped_set
shipped_ok=true
for exempt in /home/op/web/node_modules/@angular/build/private /home/op/web/node_modules/environment \
              /home/op/web/node_modules/@inquirer/password /home/op/web/sub/node_modules/x/.env \
              /home/op/api/env/lib/python3.12/site-packages/certifi/cacert.pem \
              /home/op/api/.venv/lib/python3.9/site-packages/botocore/credentials.py; do
    if ai_tools_secret_patterns__is_secret_path "${exempt}"; then fail "shipped exemption missed: ${exempt}"; shipped_ok=false; fi
done
for sealed in /home/op/api/env /home/op/api/env/lib/python3.12/cacert.pem /home/op/web/packages/app/.env \
              /home/op/api/src/__pycache__/credentials.cpython-312.pyc /home/op/web/node_modules_old/.env; do
    ai_tools_secret_patterns__is_secret_path "${sealed}" || { fail "secret-named path read as exempt: ${sealed}"; shipped_ok=false; }
done
${shipped_ok} && pass "the shipped '!' lines exempt node_modules and site-packages, and nothing beside them"

# (14) The shipped set installed as a file, which an operator appends to their own, holds the library's set: loaded
# through the file hook as an operator's file it is accepted, and the drift report then does not report a difference
# from the array. That one comparison holds the file valid in the grammar and equal to the array as a set. The control
# is a copy without one entry, which the report names as dropped.
if [[ ! -r "${SHIPPED_PATTERNS_FILE}" ]]; then
    skip_required "the shipped set as a file" "${SHIPPED_PATTERNS_FILE} is not readable -- reinstall ai-tools-base"
else
    load_status=0
    AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_PATTERNS_FILE}"
    ai_tools_secret_patterns__load 2>"${TESTDIR}/loader-err" >/dev/null || load_status=$?
    drift_status=0; drift_report="$(ai_tools_secret_patterns__format_drift)" || drift_status=$?
    if (( load_status == 0 && drift_status == 1 )) && [[ -z "${drift_report}" ]]; then
        pass "${SHIPPED_PATTERNS_FILE} loads at status 0 and holds the library's set (${#_AI_TOOLS_SECRET_PATTERNS__LINES[@]} entries)"
    else
        fail "${SHIPPED_PATTERNS_FILE} does not hold the library's set: load status ${load_status} ($(cat "${TESTDIR}/loader-err")), drift status ${drift_status}: ${drift_report}"
    fi
    grep -vxF '*.pem' "${SHIPPED_PATTERNS_FILE}" > "${TESTDIR}/shipped-without-one"
    AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/shipped-without-one"
    load_status=0; ai_tools_secret_patterns__load 2>/dev/null || load_status=$?
    drift_report="$(ai_tools_secret_patterns__format_drift)" || true
    if (( load_status == 0 )) && [[ "${drift_report}" == *"adds 0; drops 1 (*.pem)"* ]]; then
        pass "a copy of ${SHIPPED_PATTERNS_FILE} without one entry is reported dropping it"
    else
        fail "a copy without *.pem: load status ${load_status}, drift: ${drift_report}"
    fi

    # The lines as written, which the page's comparison command selects with grep '^[^#]'. The loader trims a line
    # and drops a comment after a '!' line, so an indented header line or a padded entry still loads as the set,
    # and that command prints it. The last byte is a newline, or the line appended after the file joins its last entry.
    written_status=0
    written_lines="$(grep '^[^#]' "${SHIPPED_PATTERNS_FILE}" | LC_ALL=C sort)" || written_status=$?
    array_lines="$(printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}" | LC_ALL=C sort)"
    last_byte="$(tail -c 1 "${SHIPPED_PATTERNS_FILE}")" || last_byte="unread"
    if (( written_status == 0 )) && [[ "${written_lines}" == "${array_lines}" && -z "${last_byte}" ]]; then
        pass "each line of ${SHIPPED_PATTERNS_FILE} below its header is an entry of the library's set as written, and the file ends in a newline"
    else
        fail "${SHIPPED_PATTERNS_FILE} as written: grep status ${written_status}, last byte '${last_byte}', lines that differ from the array: $(diff <(printf '%s\n' "${array_lines}") <(printf '%s\n' "${written_lines}") | tr '\n' ' ')"
    fi

    # The page's first exemption: the seeded header, the shipped file appended to it, and one '!' line after that. Each
    # exemption holds, the shipped ones and the one added, and a name the patterns list outside them stays secret.
    mkdir -p "${TESTDIR}/api"; chmod 0755 "${TESTDIR}/api"; : > "${TESTDIR}/api/.env.example"
    ai_tools_conf__get_secret_patterns_seed > "${TESTDIR}/appended"
    cat "${SHIPPED_PATTERNS_FILE}" >> "${TESTDIR}/appended"
    echo "!${TESTDIR}/api/.env.example" >> "${TESTDIR}/appended"
    AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/appended"
    load_status=0; ai_tools_secret_patterns__load 2>"${TESTDIR}/loader-err" || load_status=$?
    appended_ok=true
    for exempt in "${TESTDIR}/api/.env.example" /srv/api/node_modules/x.pem /srv/api/lib/python3.12/site-packages/x.pem; do
        classify_status=0; ai_tools_secret_patterns__is_secret_path "${exempt}" || classify_status=$?
        (( classify_status == 1 )) || { fail "after the page's append, ${exempt} is not exempt (status ${classify_status})"; appended_ok=false; }
    done
    for sealed in "${TESTDIR}/api/.env" /srv/api/x.pem; do
        classify_status=0; ai_tools_secret_patterns__is_secret_path "${sealed}" || classify_status=$?
        (( classify_status == 0 )) || { fail "after the page's append, ${sealed} is not secret (status ${classify_status})"; appended_ok=false; }
    done
    if (( load_status != 0 )); then
        fail "the seed, the shipped file and one '!' line load at status ${load_status}: $(cat "${TESTDIR}/loader-err")"
    elif ${appended_ok}; then
        pass "the seed, the shipped file appended and one '!' line keep each shipped exemption and add the new one"
    fi

    # The drift report compares the two sets line by line: one line 'token tokens' in place of the shipped 'token'
    # and 'tokens' reads as the same text where each set is joined on a space, so the case runs under that IFS.
    grep -vxF -e token -e tokens "${SHIPPED_PATTERNS_FILE}" > "${TESTDIR}/merged"
    echo 'token tokens' >> "${TESTDIR}/merged"
    AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/merged"
    load_status=0; ai_tools_secret_patterns__load 2>/dev/null || load_status=$?
    drift_status=0; drift_report="$(IFS=' '; ai_tools_secret_patterns__format_drift)" || drift_status=$?
    if (( load_status == 0 && drift_status == 0 )) \
            && [[ "${drift_report}" == *"adds 1 (token tokens); drops 2 (token, tokens)"* ]]; then
        pass "a line joining two shipped entries is reported as an addition and two drops"
    else
        fail "a line joining two shipped entries: load status ${load_status}, drift status ${drift_status}: ${drift_report}"
    fi
fi

# (15) What decided a call, published beside its status: the pattern the basename matched and the exemption that covered
# the path, each as the set in force holds it, over the (11) set. Each is empty for a name no pattern matches, and each
# is cleared on a status other than 0 or 1, each case starting from the values the case before it left.
# ai_tools_secret_patterns__is_exempt_path answers for a name no pattern matches as well, which `projects secrets lock`
# asks of every path it is given.
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-match"
ai_tools_secret_patterns__load 2>/dev/null || fail "the (11) set did not load again"
reading_ok=true
# expect_reading <path> <status> <pattern> <exemption> -- classify <path> and hold the status and both values.
expect_reading() {
    local classify_status=0
    ai_tools_secret_patterns__is_secret_path "$1" || classify_status=$?
    if [[ "${classify_status}" != "$2" || "${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}" != "$3" \
            || "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" != "$4" ]]; then
        fail "$1: status ${classify_status}, pattern '${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}', exemption '${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}' (want $2, '$3', '$4')"
        reading_ok=false
    fi
}
expect_reading /srv/app/config/deep/server.pem 1 '*.pem' /srv/app/config
expect_reading /srv/app/node_modules/x/.env 1 .env '/*/node_modules'
expect_reading /srv/app/.env 0 .env ''
expect_reading /srv/app/README.md 1 '' ''
${reading_ok} && pass "the matched pattern and the covering exemption are published as the set holds them, and cleared for a name no pattern matches"
exempt_status=0; ai_tools_secret_patterns__is_exempt_path /srv/app/config/README.md || exempt_status=$?
outside_status=0; ai_tools_secret_patterns__is_exempt_path /srv/app/README.md || outside_status=$?
if (( exempt_status == 0 && outside_status == 1 )) && [[ -z "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" ]]; then
    pass "the covering exemption is found for a path whose name no pattern matches, and none outside it"
else
    fail "is_exempt_path: under the exemption ${exempt_status} (want 0), outside ${outside_status} (want 1), exemption '${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}'"
fi
failed_reading="$( ai_tools_conf__find_covering_path() { return 2; }
    rc=0; ai_tools_secret_patterns__is_secret_path /srv/app/node_modules/x/.env >/dev/null || rc=$?
    printf '%s|%s|%s' "${rc}" "${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}" "${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" )" || true
printf '!/srv/app/config\n' > "${TESTDIR}/patterns-exemptions-only"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exemptions-only"
ai_tools_secret_patterns__load 2>/dev/null || true
AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN=stale AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION=stale
refused_status=0; ai_tools_secret_patterns__is_secret_path /srv/app/.env || refused_status=$?
if [[ "${failed_reading}" == "2||" ]] && (( refused_status == 3 )) \
        && [[ -z "${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}" ]]; then
    pass "a match the library could not make and a refused file each clear both values"
else
    fail "cleared values: a failed finder read '${failed_reading}' (want '2||'), a refused file status ${refused_status} with '${AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN}' and '${AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION}'"
fi

unset AI_TOOLS_SECRET_PATTERNS_FILE

# ── A pattern after a line that ends in an incomplete character ────────────────────────────────────────────────────
# Under a UTF-8 locale a bare `read` joins a line ending in an incomplete multibyte character with the next
# (shellcheck.rule.md, ref-section-c3u9), so a comment saved in a legacy encoding hid the pattern under it. The library
# is loaded in a shell started under the locale; the same file under the C locale is the control. The first pattern,
# which no line hides, shows the operator's file is the set in force.
listing_patterns="${TESTDIR}/listing-patterns"
printf '*.private\n# note\303\n.env\n' > "${listing_patterns}"
# is_secret_under <locale> <name>: <name> under a project is secret-named by the fixture's set.
is_secret_under() {
    # shellcheck disable=SC2016  # the inner bash expands these
    LC_ALL="$1" AI_TOOLS_SECRET_PATTERNS_FILE="${listing_patterns}" bash -c 'source "$1" && source "$2" || exit 9
        ai_tools_secret_patterns__load || exit 8
        ai_tools_secret_patterns__is_secret_path "/srv/project/$3"' _ "${CONF_LIB}" "${LIB}" "$2" 2>/dev/null
}
# drive_pattern_rows <label> <locale>: the rows named under <label>.
drive_pattern_rows() {
    local rc=0
    is_secret_under "$2" x.private || rc=$?
    report_row "$1: the pattern ahead of the comment matches" "${rc}" "status ${rc}"
    rc=0; is_secret_under "$2" .env || rc=$?
    report_row "$1: the pattern under the comment matches" "${rc}" "status ${rc}"
}
if select_utf8_locale utf8_locale "the pattern file's line rows"; then
    drive_pattern_rows "read under a UTF-8 locale" "${utf8_locale}"
    drive_pattern_rows "control, read under C" C
fi

finish
