#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/stop.sh
# Unit test for the session-stop helper (ai-tools-stop), the incident ladder's stop rung. It pins the two things
# the whole guarantee rests on -- WHICH cgroups are enumerated as sessions, and whether a cgroup is judged LIVE --
# against a synthetic cgroup tree built in TESTDIR, so every assertion runs on any host, with no session running,
# no cgroup privilege, and no host state
# signalled.
#
# WHY A FIXTURE AND NOT A LIVE SESSION. /sys/fs/cgroup is unreadable from a confined session and the shapes that matter
# (a nested init.scope, a slice holding tasks directly, a dot-named cgroup, a cgroup.procs that cannot be read)
# cannot be manufactured on a live host at all. Reading has repeatedly failed to find defects in this enumeration;
# a fixture finds them in seconds.
#
# The helper is SOURCED, which is inert by construction (it does not parse an argument and does not resolve host state
# at file scope), and the three globals the walk is expressed against are then pointed at the fixture.
# unit_working_directory is stubbed throughout, and no verdict rests on it: its real form would reach the sandbox
# account's user manager over sudo. Liveness and enumeration are exercised as written.
#
# NO REAL PROCESS CAN BE SIGNALLED. Every fixture pid is past the host's pid_max, so it has no /proc entry; the helper
# validates a pid's start time immediately before signalling and skips one it cannot read, which is asserted here rather
# than assumed. The rounds drive main() past the kill over such a tree, with a stub of `sleep` playing the kernel's side
# of cgroup.kill and the restore of the user manager stubbed or run over a stubbed systemctl. The kill primitive itself
# is exercised against real `sleep` children this test spawns and reaps, and end to end in tests/integration/stop.sh.
#
# Run as root via sudo with the rest of the suite; does not require privilege of its own, so it also runs directly
# as an unprivileged user during development. Two assertions hold only unprivileged (an UNREADABLE file, which root
# reads regardless of mode, and the helper's own root check); a root run drives those as the projects user
# through runuser rather than skipping them.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

section "session stop: enumeration, liveness, selection (unit)"

# The deployed helper is preferred (it is the token-substituted artifact the operator runs); the repo source is
# the fallback, so the suite covers the helper before the first install of a host.
STOP_HELPER="/usr/local/libexec/ai-tools/ai-tools-stop"
if [[ ! -r "${STOP_HELPER}" ]]; then
    STOP_HELPER="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/src/usr/local/libexec/ai-tools/ai-tools-stop.sh"
fi
if [[ ! -r "${STOP_HELPER}" ]]; then
    skip "session stop" "helper not readable at either the installed or the source path"
    finish; exit
fi

mktestdir
# Fixture project directories only. This helper does not read an allowlist and does not resolve an operator: it
# does not take a target, so there is no input to authorize. These paths exist purely as the working directories
# the fixture attribution map hands back for the table.
mkdir -p "${TESTDIR}/proj/alpha" "${TESTDIR}/proj/alpha-extra" "${TESTDIR}/proj/beta"

# The harness and the helper both name the sandbox account SANDBOX_USER and both declare it readonly, and a second
# `readonly` on an existing name is an error even when the value agrees -- which it does, both being the sandbox
# account. So that one failure is expected here; every other byte on stderr is not, and is asserted to be absent rather
# than discarded with it.
source_errors="${TESTDIR}/source-stderr"
# shellcheck source=/dev/null
source "${STOP_HELPER}" 2>"${source_errors}" || true

# Two assertions hold only for an UNPRIVILEGED caller (an unreadable cgroup.procs, and the helper's own root check).
# The suite runs as root, so those are re-driven as the projects user through runuser, against a readable copy
# of the helper: the installed one is root-only (750), and the projects user cannot source it. as_projects_user <cmd...>
# runs a command as that account with the copy's path first; the fixture directories it must read are opened explicitly,
# since a root umask of 077 would otherwise close them.
HELPER_COPY="${TESTDIR}/stop-helper.sh"
cp "${STOP_HELPER}" "${HELPER_COPY}"; chmod 0644 "${HELPER_COPY}"
as_projects_user() { runuser -u "${PROJECTS_USER}" -- "$@"; }
can_drop_privilege() { [[ "${EUID}" -eq 0 ]] && command -v runuser >/dev/null 2>&1; }

# The real attribution function, saved under a second name BEFORE the fixture stub replaces it. `unset -f` cannot get it
# back: overriding a function discards the original outright, so a test that stubbed first and unset later would drive
# the real function.
eval "helper_unit_working_directory() $(declare -f unit_working_directory 2>/dev/null | tail -n +2)" \
    2>/dev/null || true

if ! declare -F find_session_cgroups >/dev/null 2>&1; then
    fail "sourcing ${STOP_HELPER} defined nothing -- the helper is not inert on source"
    finish; exit
fi
if [[ -z "$(grep -v 'SANDBOX_USER: readonly variable' "${source_errors}" || true)" ]]; then
    pass "helper sources inertly (functions defined, nothing parsed, resolved or signalled)"
else
    fail "sourcing the helper wrote unexpected errors: $(< "${source_errors}")"
fi
if [[ "${SANDBOX_USER}" == "ai-tools" ]]; then
    pass "the sandbox account the helper acts on is the one the suite tests against"
else
    fail "sandbox account mismatch: helper/harness resolved '${SANDBOX_USER}'"
fi

# Fixture pids sit PAST pid_max, so no /proc entry can ever exist for one and no fixture pid can name a real process.
# This is the test's own safety property, and it has its own assertion.
_pid_max="$(< /proc/sys/kernel/pid_max)"
fixture_pid() { printf '%s' "$(( _pid_max + $1 ))"; }

# mkcg <dir> [pid...] -- a cgroup directory with the two interface files the helper reads, kept consistent with each
# other: cgroup.procs lists the tasks, cgroup.events reports whether the subtree is populated (the kernel's own
# recursive answer, which the liveness predicate prefers).
mkcg() {
    local dir="$1"; shift
    mkdir -p "${dir}"
    : > "${dir}/cgroup.procs"
    local pid
    for pid in "$@"; do printf '%s\n' "$(fixture_pid "${pid}")" >> "${dir}/cgroup.procs"; done
    printf 'populated 0\nfrozen 0\n' > "${dir}/cgroup.events"
}

# sync_events <root> -- recompute every cgroup.events in the tree the way the kernel reports it: `populated` is 1 while
# the cgroup OR ANY DESCENDANT holds a task. Written as its own pass rather than per-directory, because a parent is
# created before its children and a fixture that reported only its OWN tasks would answer "not live" for every slice --
# which is precisely the mistake the liveness predicate must not make, so the fixture must not make it either.
sync_events() {
    # Bytewise, for a name whose last byte opens a multibyte character: `read` would take the line feed into it.
    local dir LC_ALL=C
    while IFS= read -r dir; do
        local populated=0 procs
        while IFS= read -r procs; do
            [[ -s "${procs}" ]] && { populated=1; break; }
        done < <(find "${dir}" -name cgroup.procs)
        printf 'populated %d\nfrozen 0\n' "${populated}" > "${dir}/cgroup.events"
    done < <(find "$1" -type d)
}

# point_at <slice-root> <uid> -- aim the helper's two walk globals at a fixture tree. They are readonly only once
# the helper's own resolve_cgroup_layout runs, which sourcing does not do -- and this file never calls it, which is
# what keeps every main() here on a fixture slice under TESTDIR and off the real sandbox account's. Every main() call
# in this file is preceded by a point_at.
# shellcheck disable=SC2034  # read by the sourced helper's walk, not by this file
point_at() {
    SANDBOX_SLICE="$1"
    MANAGER_SERVICE="$1/user@$2.service"
}

# emitted_set -- find_session_cgroups' output as slice-relative paths, one per line, sorted, so an assertion reads
# as a set rather than depending on walk order (which is deliberately unordered).
emitted_set() {
    local line
    while read -r line; do printf '%s\n' "${line#"${SANDBOX_SLICE}"/}"; done \
        < <(find_session_cgroups) | LC_ALL=C sort
}

# ── The tree, with every shape that has ever been got wrong ──────────────────────────────────
CG="${TESTDIR}/cgroup2/user.slice/user-4242.slice"
point_at "${CG}" 4242

mkcg "${CG}"                                                        # slice root: no own tasks
mkcg "${CG}/session-3.scope"                        501             # sibling login scope
mkcg "${CG}/user@4242.service"                                      # the manager unit itself
mkcg "${CG}/user@4242.service/init.scope"           101             # systemd --user + (sd-pam)
mkcg "${CG}/user@4242.service/app.slice"                            # a slice with no own tasks
mkcg "${CG}/user@4242.service/app.slice/ai-tools-claude-code-11.service"              201
mkcg "${CG}/user@4242.service/app.slice/ai-tools-claude-code-11.service/nested.scope" 203
mkcg "${CG}/user@4242.service/app.slice/ai-tools-claude-code-12.service"              202
mkcg "${CG}/user@4242.service/app.slice/evil"                       # no tasks, must be descended
mkcg "${CG}/user@4242.service/app.slice/evil/init.scope"            301
mkcg "${CG}/user@4242.service/app.slice/.hidden.scope"              401
mkcg "${CG}/user@4242.service/app.slice/.wrap"                      # dot-named, no tasks
mkcg "${CG}/user@4242.service/app.slice/.wrap/inner.scope"          402
mkcg "${CG}/user@4242.service/weird.slice"          601             # slice holding tasks DIRECTLY
mkcg "${CG}/user@4242.service/empty.slice"                          # nothing, anywhere below it
sync_events "${TESTDIR}/cgroup2"

expected="$(LC_ALL=C sort <<'EOF'
session-3.scope
user@4242.service/app.slice/.hidden.scope
user@4242.service/app.slice/.wrap/inner.scope
user@4242.service/app.slice/ai-tools-claude-code-11.service
user@4242.service/app.slice/ai-tools-claude-code-12.service
user@4242.service/app.slice/evil/init.scope
user@4242.service/init.scope
user@4242.service/weird.slice
EOF
)"
actual="$(emitted_set)"
if [[ "${actual}" == "${expected}" ]]; then
    pass "enumeration emits exactly the session cgroups"
else
    fail "enumeration mismatch:"
    diff <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}") | sed 's/^/        /' || true
fi

# Each property named on its own, so a regression says which one broke rather than "the set changed". Every one of these
# has been wrong at some point in this helper's life.
assert_emitted() {
    if grep -qxF "$2" <<< "${actual}"; then pass "$1"; else fail "$1 (missing: $2)"; fi
}
assert_not_emitted() {
    if grep -qxF "$2" <<< "${actual}"; then fail "$1 (unexpectedly emitted: $2)"; else pass "$1"; fi
}
assert_not_emitted "the manager service holding no task of its own is descended into, not emitted" "user@4242.service"
assert_not_emitted "a parent slice is never offered as a stoppable thing" "user@4242.service/app.slice"
assert_emitted "the manager's OWN init.scope is enumerated -- NOTHING is exempt, because an exemption is a cgroup a session can move into" \
    "user@4242.service/init.scope"
assert_not_emitted "a unit's nested cgroup is part of it, not a session" \
    "user@4242.service/app.slice/ai-tools-claude-code-11.service/nested.scope"
assert_emitted "a NESTED init.scope is enumerated too -- no name is treated as special anywhere" \
    "user@4242.service/app.slice/evil/init.scope"
assert_emitted "a login scope beside the manager is found"        "session-3.scope"
assert_emitted "a slice holding tasks directly is found"          "user@4242.service/weird.slice"
assert_emitted "a DOT-NAMED cgroup cannot hide from the walk" \
    "user@4242.service/app.slice/.hidden.scope"
assert_emitted "a unit inside a DOT-NAMED parent cannot hide from the walk" \
    "user@4242.service/app.slice/.wrap/inner.scope"

# A slice root that holds tasks directly is itself a session -- the "belongs to no unit at all" case, reported rather
# than skipped. Asserted on the absolute path, since its slice-relative form is the empty string.
printf '%s\n' "$(fixture_pid 999)" > "${CG}/cgroup.procs"
# Captured ahead of the search (ref-section-d9x2).
slice_root_emission="$(find_session_cgroups)"
if grep -qxF "${CG}" <<< "${slice_root_emission}"; then
    pass "a slice ROOT holding tasks directly is emitted"
else
    fail "a slice ROOT holding tasks directly is not emitted"
fi
: > "${CG}/cgroup.procs"

# ── has_own_tasks: own tasks only, and fail-closed where a failure is distinguishable ─────────
section "has_own_tasks"

if has_own_tasks "${CG}/user@4242.service/app.slice"; then
    fail "a slice whose tasks all live in the units below it must have no OWN tasks"
else
    pass "a slice whose tasks live in its units has no own tasks"
fi
if has_own_tasks "${CG}/user@4242.service/weird.slice"; then
    pass "a slice holding tasks directly has own tasks"
else
    fail "a slice holding tasks directly must report own tasks"
fi
if has_own_tasks "${TESTDIR}/cgroup2/gone"; then
    fail "a removed cgroup must read as empty -- that is what a completed kill looks like"
else
    pass "a removed cgroup reads as empty"
fi

# THREADED CGROUP: cgroup.procs exists and is permission-readable, but the read itself fails (EOPNOTSUPP
# under a threaded root) while live threads sit in the cgroup. Bash cannot tell that failed read from a clean EOF --
# verified, both give `read` status 1 and an empty value -- so the corroborating source is cgroup.threads,
# which the kernel keeps readable in every cgroup. The fixture reproduces the SHAPE (a read that fails
# on a permission-readable path) with a directory in place of the file, which fails the same way for root and non-root
# alike.
threaded="${TESTDIR}/cgroup2/threaded"
mkdir -p "${threaded}/cgroup.procs"
printf '%s\n' "$(fixture_pid 700)" > "${threaded}/cgroup.threads"
if has_own_tasks "${threaded}"; then
    pass "a threaded cgroup whose cgroup.procs cannot be read reports LIVE via cgroup.threads"
else
    fail "a threaded cgroup read as empty is a fail-open on the liveness predicate"
fi

# PERMISSION-UNREADABLE: the other distinguishable failure, and the one `-r` answers directly.
unreadable="${TESTDIR}/cgroup2/unreadable"
mkcg "${unreadable}" 702
chmod 000 "${unreadable}/cgroup.procs"
# Root reads any mode, so the predicate is asked as the projects user, for whom the mode holds.
if [[ "${EUID}" -ne 0 ]]; then
    if has_own_tasks "${unreadable}"; then
        pass "an unreadable cgroup.procs reports LIVE, never empty"
    else
        fail "an unreadable cgroup.procs read as empty is a fail-open"
    fi
elif ! can_drop_privilege; then
    skip "an unreadable cgroup.procs reports LIVE" "runuser unavailable to ask the predicate unprivileged"
else
    chmod 0755 "${TESTDIR}/cgroup2" "${unreadable}"
    # shellcheck disable=SC2016  # $1/$2 are the inner shell's positionals
    if as_projects_user bash -c 'source "$1" 2>/dev/null; has_own_tasks "$2"' _ "${HELPER_COPY}" "${unreadable}"; then
        pass "an unreadable cgroup.procs reports LIVE, never empty (asked as ${PROJECTS_USER})"
    else
        fail "an unreadable cgroup.procs read as empty for ${PROJECTS_USER} is a fail-open"
    fi
fi
chmod 644 "${unreadable}/cgroup.procs"

# ── cgroup_pids: the whole subtree, deepest first, counted once ───────────────────────────────
section "cgroup_pids"

unit11="${CG}/user@4242.service/app.slice/ai-tools-claude-code-11.service"
mapfile -t collected < <(cgroup_pids "${unit11}")
if [[ "${#collected[@]}" -eq 2 ]]; then
    pass "a unit's pid count includes its nested cgroups and counts each once"
else
    fail "expected 2 pids for the unit and its nested scope, got ${#collected[@]}: ${collected[*]}"
fi
if [[ "${collected[0]}" == "$(fixture_pid 203)" && "${collected[1]}" == "$(fixture_pid 201)" ]]; then
    pass "pids are emitted deepest-first, so children are signalled before their parents"
else
    fail "expected the nested pid first, got: ${collected[*]}"
fi
mapfile -t collected < <(cgroup_pids "${CG}/user@4242.service/app.slice")
if [[ "${#collected[@]}" -eq 6 ]]; then
    pass "a subtree's pids are collected across every descendant cgroup"
else
    fail "expected 6 pids under app.slice, got ${#collected[@]}: ${collected[*]}"
fi

# ── cgroup_is_live: the verification predicate, which must never fail open ────────────────────
section "cgroup_is_live"

if cgroup_is_live "${unit11}"; then
    pass "a populated cgroup is live"
else
    fail "a populated cgroup must be live"
fi
if cgroup_is_live "${CG}/user@4242.service/empty.slice"; then
    fail "an empty cgroup with an empty subtree must not be live"
else
    pass "an empty cgroup is not live"
fi
if cgroup_is_live "${TESTDIR}/cgroup2/gone"; then
    fail "a removed cgroup must not be live -- that is the successful outcome"
else
    pass "a removed cgroup is not live"
fi

# THE REGRESSION THIS PREDICATE EXISTS TO NOT HAVE: an earlier form was `[[ -n "$(cgroup_pids "$1" | head -n1)" ]]`,
# which answers "no tasks" when `head` is absent -- reporting a stop complete while the session runs. It is now walked
# in-shell, so it must hold with no external command reachable at all.
# shellcheck disable=SC2123  # emptying PATH inside the subshell is the point of the assertion
if ( PATH=/nonexistent; cgroup_is_live "${unit11}" ); then
    pass "liveness holds with PATH=/nonexistent (no external command on the verification path)"
else
    fail "liveness must not depend on an external command"
fi
# shellcheck disable=SC2123  # same reason as the earlier disable
if ( PATH=/nonexistent; cgroup_is_live "${CG}/user@4242.service/empty.slice" ); then
    fail "an empty cgroup must still read empty with PATH=/nonexistent"
else
    pass "an empty cgroup still reads empty with PATH=/nonexistent"
fi

# cgroup.events is the kernel's own recursive answer and is consulted first; a cgroup whose own procs are empty
# but whose DESCENDANT holds tasks is live either way.
if cgroup_is_live "${CG}/user@4242.service/app.slice"; then
    pass "a cgroup whose descendant holds tasks is live"
else
    fail "a parent of a populated cgroup must be live"
fi
# Present but unreadable, and present without a `populated` line: unprovable, so LIVE.
events_broken="${TESTDIR}/cgroup2/events-broken"
mkcg "${events_broken}"
printf 'frozen 0\n' > "${events_broken}/cgroup.events"
if cgroup_is_live "${events_broken}"; then
    pass "a cgroup.events with no populated line reports LIVE, never empty"
else
    fail "an unprovable cgroup.events read as empty is a fail-open"
fi
# With cgroup.events absent the walk is the fallback, and must agree with it.
events_absent="${TESTDIR}/cgroup2/events-absent"
mkcg "${events_absent}/child" 703
mkcg "${events_absent}"
rm -f "${events_absent}/cgroup.events" "${events_absent}/child/cgroup.events"
if cgroup_is_live "${events_absent}"; then
    pass "with no cgroup.events the walk finds a task in a descendant"
else
    fail "the walk fallback must find a task in a descendant"
fi

# ── The kill primitive, against real processes this test owns ─────────────────────────────────
section "signalling"

# A fixture pid is past pid_max, so it has no /proc entry -- the property every assertion here leans on, and the reason
# a fixture can never name a real process.
if pid_start_time "$(fixture_pid 201)" >/dev/null 2>&1; then
    fail "a fixture pid must have no /proc entry"
else
    pass "a fixture pid has no /proc entry, so it can never be signalled"
fi
# A pid that exits between the readability test and the read reaches a read that fails; its error stays off the table
# the operator reads. The function's text is run with the readability line removed and its /proc path pointed
# at an absent file, the state the read meets after that exit, under the helper's own `set -u` without `set -e`.
read_functions start_time_text "${STOP_HELPER}" pid_start_time || { finish; exit 1; }
start_time_text="${start_time_text//\[\[ -r \"\/proc\/\$1\/stat\" \]\] || return 1/:}"
start_time_text="${start_time_text//\/proc\/\$1\/stat/\$1}"
# shellcheck disable=SC2016  # the inner shell expands these, not this one
race_out="$(bash -c 'set -u; eval "$1"; pid_start_time "$2" >/dev/null; printf "status=%s\n" "$?"' _ \
    "${start_time_text}" "${TESTDIR}/absent-stat" 2>&1)" || true
# shellcheck disable=SC2016  # the pattern matches the literal "$1" text of the rewritten read
if [[ "${start_time_text}" != *'[[ -r'* && "${start_time_text}" == *'< "$1"'* && "${race_out}" == "status=1" ]]; then
    pass "a start-time read that fails past the readability test returns 1 and writes nothing to stderr"
else
    fail "a start-time read failing past the readability test: ${race_out//$'\n'/ | }"
fi

sleep 30 &
victim=$!
victim_start="$(pid_start_time "${victim}")"
if [[ -n "${victim_start}" && "${victim_start}" =~ ^[0-9]+$ ]]; then
    pass "a process' start time is read from /proc/<pid>/stat"
else
    fail "start time unreadable for a live child: '${victim_start}'"
fi

# A pid whose start time no longer matches what was collected is a RECYCLED pid, and is skipped rather than signalled
# blind. Driven with a deliberately wrong start time on a live process: it must survive.
signal_pids_validated TERM "${victim}:$(( victim_start + 1 ))"
sleep 0.3
if kill -0 "${victim}" 2>/dev/null; then
    pass "a pid whose start time changed is never signalled"
else
    fail "a mismatched start time must skip the pid -- a recycled pid was signalled"
fi

# And the matching pid is signalled.
signal_pids_validated TERM "${victim}:${victim_start}"
waited=0
while kill -0 "${victim}" 2>/dev/null && (( waited < 30 )); do sleep 0.1; waited=$(( waited + 1 )); done
if kill -0 "${victim}" 2>/dev/null; then
    fail "a validated pid was not signalled"
    kill -KILL "${victim}" 2>/dev/null || true
else
    pass "a pid whose start time still matches is signalled"
fi
wait "${victim}" 2>/dev/null || true

# ── Selection: which sessions a request picks, driven through main() ──────────────────────────
section "selection"

# The one stub: the real form asks the sandbox account's user manager over the machine transport or sudo, which is
# attribution and never liveness. Here it is a fixture map, so selection is deterministic and no bus, no sudo
# and no live unit are involved.
declare -A FIXTURE_WORKING_DIR=()
unit_working_directory() { printf '%s' "${FIXTURE_WORKING_DIR[$1]:-}"; }

# A tree with a mix of attributable and unattributable sessions. Attribution is DISPLAY ONLY -- it does not select
# a target -- so what these assert is that every session is selected regardless of it, and that an unreadable working
# directory costs a label rather than a target.
CG2="${TESTDIR}/cgroup2b/user.slice/user-4242.slice"
point_at "${CG2}" 4242
mkcg "${CG2}"
mkcg "${CG2}/user@4242.service"
mkcg "${CG2}/user@4242.service/init.scope"  110
mkcg "${CG2}/user@4242.service/app.slice"
mkcg "${CG2}/user@4242.service/app.slice/ai-tools-claude-code-21.service" 211 213
mkcg "${CG2}/user@4242.service/app.slice/ai-tools-claude-code-22.service" 212
mkcg "${CG2}/user@4242.service/app.slice/ai-tools-claude-code-23.service" 214
sync_events "${TESTDIR}/cgroup2b"
FIXTURE_WORKING_DIR=(
    [ai-tools-claude-code-21.service]="${TESTDIR}/proj/alpha"
    [ai-tools-claude-code-22.service]="${TESTDIR}/proj/alpha/sub/dir"
    [ai-tools-claude-code-23.service]="${TESTDIR}/proj/alpha-extra"
)

# The caller identity recorded in the trail. In production it comes from sudo, and is recorded rather than consulted --
# this command does not take an authorization input.
# shellcheck disable=SC2034  # CALLER/SANDBOX_UID are read by the sourced helper
CALLER="${PROJECTS_USER}"
# shellcheck disable=SC2034  # same reason as the earlier disable
SANDBOX_UID=4242

# run_main <dry-run?> -- set the request the way the argument parser would and run main(), capturing its output
# and status. This file passes true alone: a dry run returns BEFORE the confirmation, which run_main does not answer.
# run_stop, under the rounds, drives the run past it.
# shellcheck disable=SC2034  # the request globals are read by the sourced helper's main()
run_main() {
    DRY_RUN="$1"; ASSUME_YES=false; FORCE_KILL=false
    set +e
    MAIN_OUTPUT="$(main 2>&1)"
    MAIN_STATUS=$?
    set -e
}

run_main true
if (( MAIN_STATUS == 0 )) && grep -q '3 agent session' <<< "${MAIN_OUTPUT}"; then
    pass "a dry run reports every session in the slice and changes nothing (exit 0)"
else
    fail "dry run: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# THE TWO COUNTS ARE REPORTED APART, NEVER SUMMED. The fixture slice holds three agent sessions and the manager's own
# init.scope, and the four of them are stopped identically -- but the line an operator reads first during an incident,
# and answers the confirmation against, must not call four cgroups four agent sessions. The plumbing row is still
# in the table: separated, not omitted.
if grep -q '^3 agent session(s) would be terminated' <<< "${MAIN_OUTPUT}" \
        && grep -qE '^  init\.scope .* -  \(account plumbing\)$' <<< "${MAIN_OUTPUT}"; then
    pass "the account's own plumbing is counted apart from the agent sessions, and still listed"
else
    fail "the plumbing split is missing from the dry run: ${MAIN_OUTPUT}"
fi

# THE PROPERTY THAT REPLACED SCOPING. Every one of these is selected, including the session whose project merely shares
# a path prefix with another and the manager's own init.scope. No cgroup here is a target to be matched, so there
# is no prefix trap and no exemption to get wrong.
for expect_unit in ai-tools-claude-code-21.service ai-tools-claude-code-22.service \
                   ai-tools-claude-code-23.service; do
    if grep -q "${expect_unit}" <<< "${MAIN_OUTPUT}"; then
        pass "${expect_unit} is selected -- selection does not consult the project at all"
    else
        fail "${expect_unit} was not selected: ${MAIN_OUTPUT}"
    fi
done

# ATTRIBUTION CANNOT COST A SESSION ITS STOP. A unit whose working directory cannot be read is still selected and simply
# shows as `unknown`; the old behaviour refused the whole run. This is the assertion that a misreporting session
# does not gain an exemption by lying.
FIXTURE_WORKING_DIR[ai-tools-claude-code-22.service]=""
run_main true
if (( MAIN_STATUS == 0 )) \
        && grep -q 'ai-tools-claude-code-22.service' <<< "${MAIN_OUTPUT}" \
        && grep -q 'unknown' <<< "${MAIN_OUTPUT}"; then
    pass "a session with no readable project is still selected, shown as 'unknown'"
else
    fail "unattributable session: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
FIXTURE_WORKING_DIR[ai-tools-claude-code-22.service]="${TESTDIR}/proj/alpha/sub/dir"

# AGENT ROWS ARE IN PROJECT ORDER, EACH PROJECT BY ITS FULL PATH. The order compares the paths bytewise, so proj/alpha,
# proj/alpha-extra and proj/alpha/sub/dir come in that order whatever order the walk found them in, and each row shows
# the whole path: a directory's name alone does not say which checkout the stop reaches, since the other checkouts
# of that name are not in the table. Two projects sharing a name in different directories therefore read apart
# without a rule of their own, and the order stays the paths' order.
run_main true
agent_rows="$(awk '/^  ai-tools-claude-code-2[123]\.service / { print $1 " " $NF }' <<< "${MAIN_OUTPUT}" | tr '\n' '|')"
if [[ "${agent_rows}" == "ai-tools-claude-code-21.service ${TESTDIR}/proj/alpha|ai-tools-claude-code-23.service ${TESTDIR}/proj/alpha-extra|ai-tools-claude-code-22.service ${TESTDIR}/proj/alpha/sub/dir|" ]]; then
    pass "agent rows are in project order, each project shown by its full path"
else
    fail "agent rows in project order by path: '${agent_rows}'"
fi
FIXTURE_WORKING_DIR[ai-tools-claude-code-22.service]="${TESTDIR}/other/alpha"
run_main true
agent_rows="$(awk '/^  ai-tools-claude-code-2[123]\.service / { print $1 " " $NF }' <<< "${MAIN_OUTPUT}" | tr '\n' '|')"
if [[ "${agent_rows}" == "ai-tools-claude-code-22.service ${TESTDIR}/other/alpha|ai-tools-claude-code-21.service ${TESTDIR}/proj/alpha|ai-tools-claude-code-23.service ${TESTDIR}/proj/alpha-extra|" ]]; then
    pass "two projects sharing a directory name read apart by their full paths, in path order"
else
    fail "projects sharing a name: '${agent_rows}'"
fi
FIXTURE_WORKING_DIR[ai-tools-claude-code-22.service]="${TESTDIR}/proj/alpha/sub/dir"

# A WORKING DIRECTORY THAT IS NOT AN ABSOLUTE PATH YIELDS AN EMPTY VALUE. systemd renders the "missing is ok" flag
# as a `!` prefix over d-bus (`WorkingDirectory=!/opt/ai-tools`), and an unstripped one reached the operator inside
# an ai-tools.projects.handback command that will not run -- and that, pasted into an interactive bash, is not even
# inert. Driven through the real function, with the systemctl calls it makes stubbed out.
systemctl() { printf 'WorkingDirectory=%s\n' "${STUB_WORKING_DIR}"; }
timeout()   { shift; "$@"; }
for stub_case in "!/srv/p:/srv/p" "-/srv/p:/srv/p" "/srv/p:/srv/p" "~:" "!~:" "relative/p:" ":"; do
    STUB_WORKING_DIR="${stub_case%%:*}"
    marker_got="$(helper_unit_working_directory some.service)"
    if [[ "${marker_got}" == "${stub_case#*:}" ]]; then
        pass "WorkingDirectory '${STUB_WORKING_DIR}' resolves to '${stub_case#*:}'"
    else
        fail "WorkingDirectory '${STUB_WORKING_DIR}': expected '${stub_case#*:}', got '${marker_got}'"
    fi
done
unset -f systemctl timeout

# A LOGIN SESSION SCOPE IS A STEP RUN AS THE ACCOUNT, NOT PLUMBING. logind places one directly under the account's slice
# for a `sudo -u` or a `runuser` that crossed pam_systemd, outside the user manager, and the policy unload reads it
# as live. The table names it as a step with what its first process runs, the manager's init.scope beside it stays
# account plumbing, and the headline counts the step apart and does not say that no session is running. A fixture pid
# has no /proc entry, so the command reads `unknown`; cgroup_first_command is driven over a real process further down.
CG3="${TESTDIR}/cgroup2d/user.slice/user-4242.slice"
point_at "${CG3}" 4242
mkcg "${CG3}"
mkcg "${CG3}/session-c142.scope" 130 131
mkcg "${CG3}/user@4242.service"
mkcg "${CG3}/user@4242.service/init.scope" 120
sync_events "${TESTDIR}/cgroup2d"
run_main true
if (( MAIN_STATUS == 0 )) \
        && grep -q "session-c142.scope.*(a step run as ${SANDBOX_USER}: unknown)" <<< "${MAIN_OUTPUT}" \
        && grep -q 'init.scope.*(account plumbing)' <<< "${MAIN_OUTPUT}" \
        && grep -q "1 step(s) run as the ${SANDBOX_USER} account" <<< "${MAIN_OUTPUT}" \
        && ! grep -qi 'no agent session is running' <<< "${MAIN_OUTPUT}"; then
    pass "a login session scope is listed as a step run as the account, counted apart, and the headline names it"
else
    fail "the session scope's row or headline: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
# Beside an agent session, the step is counted in a clause of its own and listed after the agent rows.
mkcg "${CG3}/user@4242.service/app.slice"
mkcg "${CG3}/user@4242.service/app.slice/ai-tools-claude-code-31.service" 140
sync_events "${TESTDIR}/cgroup2d"
FIXTURE_WORKING_DIR[ai-tools-claude-code-31.service]="${TESTDIR}/proj/alpha"
run_main true
table_order="$(grep -oE 'ai-tools-claude-code-31.service|session-c142.scope|init.scope' <<< "${MAIN_OUTPUT}" | tr '\n' ' ')"
if (( MAIN_STATUS == 0 )) && grep -q '1 agent session(s) would be terminated' <<< "${MAIN_OUTPUT}" \
        && grep -qE "^  session-c142\.scope .* -  \(a step run as ${SANDBOX_USER}: unknown\)$" <<< "${MAIN_OUTPUT}" \
        && grep -qF "The stop ends every process in the ${SANDBOX_USER} account's slice" <<< "${MAIN_OUTPUT}" \
        && [[ "${table_order}" == "ai-tools-claude-code-31.service session-c142.scope init.scope " ]]; then
    pass "beside an agent session the step is listed after the agent rows and before the plumbing, and the closing line names the slice"
else
    fail "agent plus step: status ${MAIN_STATUS}, order '${table_order}', output: ${MAIN_OUTPUT}"
fi
# A LAUNCH SCOPE PAIRS WITH ITS SESSION. ai-tools-run names its unit for its own pid, and runs inside the scope
# the launch wrapper's `sudo -u` opened, so a scope holding a pid that is the complete numeric suffix of a selected
# agent unit is that session's launch scope: labelled with the unit, listed after the agent rows, and counted with its
# session rather than as a step. A scope holding a pid that is only the tail of a unit's number does not pair and stays
# a step, as session-c142.scope does, whose pids are not in any unit's name.
launch_pid="$(fixture_pid 160)"; near_pid="$(fixture_pid 170)"
mkcg "${CG3}/user@4242.service/app.slice/ai-tools-claude-code-${launch_pid}.service" 161
mkcg "${CG3}/session-c150.scope" 160 162
mkcg "${CG3}/user@4242.service/app.slice/ai-tools-claude-code-9${near_pid}.service" 171
mkcg "${CG3}/session-c151.scope" 170
sync_events "${TESTDIR}/cgroup2d"
run_main true
table_classes="$(awk '/^  SESSION / { rows = 1; next } /^  the processes in each:/ { rows = 0 } rows { print ($1 == "\\_" ? $2 : $1) }' <<< "${MAIN_OUTPUT}" \
    | sed -e 's/^ai-tools-claude-code-.*/A/' -e 's/^session-c150\.scope$/L/' -e 's/^session-c1.*/S/' -e 's/^init\.scope$/P/' \
    | tr '\n' ' ')"
if (( MAIN_STATUS == 0 )) \
        && grep -q "^3 agent session(s) would be terminated. Nothing was changed.$" <<< "${MAIN_OUTPUT}" \
        && [[ "${table_classes}" == "A A L A S S P " ]] \
        && grep -qE "^   \\\\_ session-c150\\.scope +${launch_pid} +2 +- +\\(launch\\)$" \
            <<<"$(grep -A1 "^  ai-tools-claude-code-${launch_pid}.service " <<< "${MAIN_OUTPUT}")" \
        && grep -qF "the processes in each: systemd-cgls --no-pager -u user-4242.slice" <<< "${MAIN_OUTPUT}"; then
    pass "a scope holding the pid an agent unit is named for is that session's launch scope, placed under it with that pid, and the table names the process view"
else
    fail "the launch scope: status ${MAIN_STATUS}, classes '${table_classes}', output: ${MAIN_OUTPUT}"
fi
if grep -qE "^  session-c151\.scope .* -  \(a step run as ${SANDBOX_USER}: unknown\)$" <<< "${MAIN_OUTPUT}"; then
    pass "a scope whose pid is only the tail of an agent unit's number stays a step"
else
    fail "the near-match scope: output: ${MAIN_OUTPUT}"
fi
# BY IS THE KERNEL'S CREDENTIAL FOR WHOEVER STARTED THE SCOPE. The scope's entry process is the listed pid whose parent
# is outside it, and BY is that parent's real uid, named from /etc/passwd. A shell the projects user runs stands
# in for the operator's shell: with its child alone in the scope, BY names the projects user; with the shell
# in the scope too, the entry moves up to the shell, whose parent is runuser, run by root -- the control that the walk
# finds the entry and does not read the first pid listed.
if can_drop_privilege; then
    by_pid_file="${TESTDIR}/by-pid"; : > "${by_pid_file}"; chmod 0666 "${by_pid_file}"
    # shellcheck disable=SC2016  # the $! and $1 are for the inner bash, not this shell
    runuser -u "${PROJECTS_USER}" -- bash -c 'sleep 30 & printf "%s %s\n" "$$" "$!" > "$1"; wait' _ "${by_pid_file}" &
    by_runner=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [[ -s "${by_pid_file}" ]] && break; sleep 0.2; done
    read -r by_shell by_child < "${by_pid_file}"
    by_cg="${TESTDIR}/by-scope"; mkdir -p "${by_cg}"
    printf '%s\n' "${by_child}" > "${by_cg}/cgroup.procs"
    by_alone="$(account_name "$(scope_launcher_uid "${by_cg}")")"
    printf '%s\n' "${by_shell}" "${by_child}" > "${by_cg}/cgroup.procs"
    by_with_shell="$(account_name "$(scope_launcher_uid "${by_cg}")")"
    kill "${by_child}" "${by_shell}" 2>/dev/null || true; wait "${by_runner}" 2>/dev/null || true
    if [[ "${by_alone}" == "${PROJECTS_USER}" && "${by_with_shell}" == root ]]; then
        pass "BY names the real uid of the process that started the scope, found by walking to the scope's entry"
    else
        fail "BY read '${by_alone}' with the child alone and '${by_with_shell}' with its shell in the scope"
    fi
else
    skip "BY over a real process" "needs root and runuser to start a process as the projects user"
fi
if [[ "$(account_name 2147483646)" == 2147483646 && "$(account_name 0)" == root ]]; then
    pass "account_name names an account /etc/passwd lists and prints the uid of one it does not"
else
    fail "account_name read '$(account_name 0)' for 0 and '$(account_name 2147483646)' for 2147483646"
fi
# The program a step's first process runs is the account's data: argv[0] alone, read from /proc as root, reduced
# to printable ASCII and capped. Real processes stand in: one whose argv[0] carries an escape byte and runs past
# the cap, and one whose arguments must not be printed, since a command line can carry a credential. A cgroup
# with no process is the control that reads `unknown`. The stand-in is bash, an ELF binary on every host, so /proc shows
# the argv[0] `exec -a` gives it. A coreutils program can be a script whose interpreter replaces argv[0]: the multi-call
# coreutils of an EL10 container image is one. Bash blocks reading a FIFO it holds open both ways until the timeout.
step_fifo="${TESTDIR}/step-fifo"; mkfifo "${step_fifo}"
( exec -a step-short bash -c 'read -r -t 30 line <> "$1"' _ "${step_fifo}" 31 ) &
step_pid=$!
step_cg="${TESTDIR}/step-real"; mkdir -p "${step_cg}"; printf '%s\n' "${step_pid}" > "${step_cg}/cgroup.procs"
sleep 0.2
step_command="$(cgroup_first_command "${step_cg}")"
kill "${step_pid}" 2>/dev/null || true; wait "${step_pid}" 2>/dev/null || true
if [[ "${step_command}" == step-short ]]; then
    pass "a step's command is its argv[0] alone, without the arguments"
else
    fail "cgroup_first_command printed more than argv[0]: '$(printf '%q' "${step_command}")'"
fi
( exec -a $'step\e[2J'"$(printf 'x%.0s' {1..100})" bash -c 'read -r -t 30 line <> "$1"' _ "${step_fifo}" 31 ) &
step_pid=$!
printf '%s\n' "${step_pid}" > "${step_cg}/cgroup.procs"
sleep 0.2
step_command="$(cgroup_first_command "${step_cg}")"
kill "${step_pid}" 2>/dev/null || true; wait "${step_pid}" 2>/dev/null || true
if [[ "${step_command}" == 'step?[2Jxxx'* && "${step_command}" == *'~' && ${#step_command} -eq 80 \
        && "${step_command}" != *$'\e'* ]]; then
    pass "a step's command is read from /proc, its escape byte reduced, and capped at 80 characters"
else
    fail "cgroup_first_command over a real process read: '$(printf '%q' "${step_command}")'"
fi
: > "${step_cg}/cgroup.procs"
if [[ "$(cgroup_first_command "${step_cg}")" == unknown ]]; then
    pass "control: a cgroup with no process reads unknown"
else
    fail "cgroup_first_command over an empty cgroup read: '$(cgroup_first_command "${step_cg}")'"
fi

# With the account's own services alone, the headline says that they are what runs.
point_at "${TESTDIR}/cgroup2f/user.slice/user-4242.slice" 4242
mkcg "${SANDBOX_SLICE}"
mkcg "${SANDBOX_SLICE}/user@4242.service"
mkcg "${SANDBOX_SLICE}/user@4242.service/init.scope" 190
sync_events "${TESTDIR}/cgroup2f"
run_main true
if (( MAIN_STATUS == 0 )) \
        && grep -qxF "No agent session is running. Only the ${SANDBOX_USER} user manager and its services are active. Nothing was changed." \
            <<< "${MAIN_OUTPUT}"; then
    pass "a slice holding the account's own services alone is headed as that"
else
    fail "the headline over the account's own services: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# An empty slice is not an error: no session running is a successful stop.
point_at "${TESTDIR}/cgroup2c/user.slice/user-4242.slice" 4242
mkcg "${SANDBOX_SLICE}"
run_main true
if (( MAIN_STATUS == 0 )) && grep -qi 'no agent session' <<< "${MAIN_OUTPUT}"; then
    pass "no session running is exit 0, not an error"
else
    fail "empty slice: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# ── One live reading, the rounds over it, and the verdict ─────────────────────────────────────
section "the live reading"

# A CGROUP THE SWEEP CAN FIND LIVE IS ONE THE TABLE LISTS. A threaded cgroup's cgroup.procs does not read while
# cgroup.threads lists its tasks, so it is live without a pid to show: the table prints `-` for one, and the run goes
# on past it. A directory in the file's place fails the read for root as well. The control is the same cgroup with both
# files empty.
CG4="${TESTDIR}/cgroup2e/user.slice/user-4242.slice"
point_at "${CG4}" 4242
mkcg "${CG4}"
mkcg "${CG4}/user@4242.service"
mkcg "${CG4}/user@4242.service/app.slice"
threaded_unit="${CG4}/user@4242.service/app.slice/ai-tools-claude-code-41.service"
mkcg "${threaded_unit}"
rm -f "${threaded_unit}/cgroup.procs"; mkdir "${threaded_unit}/cgroup.procs"
printf '%s\n' "$(fixture_pid 410)" > "${threaded_unit}/cgroup.threads"
printf 'populated 1\nfrozen 0\n' > "${threaded_unit}/cgroup.events"
FIXTURE_WORKING_DIR[ai-tools-claude-code-41.service]="${TESTDIR}/proj/alpha"
run_main true
if (( MAIN_STATUS == 0 )) \
        && grep -qE "^  ai-tools-claude-code-41\.service +- +0 +- +${TESTDIR}/proj/alpha$" <<< "${MAIN_OUTPUT}" \
        && ! grep -q 'unbound variable' <<< "${MAIN_OUTPUT}"; then
    pass "a live cgroup whose cgroup.procs does not read is in the table, with - for its pid"
else
    fail "a live cgroup without a listed pid: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
rmdir "${threaded_unit}/cgroup.procs"; : > "${threaded_unit}/cgroup.procs"; : > "${threaded_unit}/cgroup.threads"
printf 'populated 0\nfrozen 0\n' > "${threaded_unit}/cgroup.events"
run_main true
if (( MAIN_STATUS == 0 )) && ! grep -q 'ai-tools-claude-code-41' <<< "${MAIN_OUTPUT}"; then
    pass "control: the same cgroup with both files empty is not in the table"
else
    fail "an empty cgroup is in the table: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# THE ACCOUNT CHOOSES A CGROUP'S NAME, and a name read back changed is another path, which reads as removed
# and so as empty: a cgroup named with a trailing space would leave the table and the verdict together. The other names
# hold what an array subscript, a glob or a command substitution would act on.
hostile_names=('trailing.scope ' 'br]ack[et.scope' 'star*.scope' '$(touch x).scope' 'back\slash.scope' '"quoted".scope'
    $'bytes\xc3.scope' $'unfinished\xc3')
for hostile_name in "${hostile_names[@]}"; do mkcg "${CG4}/user@4242.service/app.slice/${hostile_name}" 420; done
sync_events "${TESTDIR}/cgroup2e"
# read_live_names: the live set as main() reads it, each path reduced to its last component, in live_names, sorted
# bytewise. Run under a UTF-8 locale, where a name ending in an unfinished character takes the line feed after it.
read_live_names() {
    local -a live_cgroups=()
    _ai_tools_stop__read_live_cgroups 2>/dev/null
    mapfile -t live_names < <(printf '%s\n' "${live_cgroups[@]##*/}" | LC_ALL=C sort)
}
mapfile -t hostile_names < <(printf '%s\n' "${hostile_names[@]}" | LC_ALL=C sort)
unfinished_read="$(LC_ALL=C.UTF-8; printf 'unfinished\xc3\nnext\n' | { n=0; while IFS= read -r _; do n=$(( n + 1 )); done; printf '%s' "${n}"; })"
if [[ "${unfinished_read}" == 2 ]]; then
    note "the unfinished name" "this bash reads both rows under C.UTF-8, so the byte case is not a regression case here"
fi
LC_ALL=C.UTF-8 read_live_names
if [[ "$(LC_ALL=C; printf '%s\n' "${live_names[@]}")" == "$(LC_ALL=C; printf '%s\n' "${hostile_names[@]}")" ]]; then
    pass "each cgroup is read by the exact name the account gave it, a trailing space and an unfinished character included"
else
    fail "the live names: $(printf '%q ' "${live_names[@]}") -- expected: $(printf '%q ' "${hostile_names[@]}")"
fi
LC_ALL=C.UTF-8 run_main true
if (( MAIN_STATUS == 0 )) && [[ "$(grep -caE '\((account plumbing|service unknown)\)$' <<< "${MAIN_OUTPUT}")" == "${#hostile_names[@]}" ]]; then
    pass "the table has one row for each of them"
else
    fail "the table over hostile names: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# A TASK DEEPER THAN A PATH CAN NAME IS STILL THE SLICE'S. The tree is built with relative names, as an account would
# build it: the absolute name of its last cgroup is past the kernel's pathname limit, so the walk cannot read it
# and prints nothing, while the slice's own cgroup.events reads populated.
point_at "${TESTDIR}/cgroup2g/user.slice/user-4242.slice" 4242
mkcg "${SANDBOX_SLICE}"; mkcg "${SANDBOX_SLICE}/user@4242.service"
printf 'populated 1\nfrozen 0\n' > "${SANDBOX_SLICE}/cgroup.events"
deep_name="$(printf 'd%.0s' {1..200})"
( cd "${SANDBOX_SLICE}/user@4242.service" && for _ in {1..21}; do
      mkdir "${deep_name}" && cd "${deep_name}" || exit 1
      : > cgroup.procs; printf 'populated 1\nfrozen 0\n' > cgroup.events
  done; fixture_pid 430 > cgroup.procs ) || fail "the deep fixture could not be built"
live_cgroups=()
if [[ -n "$(_ai_tools_stop__list_live_cgroups 2>/dev/null)" ]]; then
    fail "control: the walk lists the task below the pathname limit, so the case below does not test the slice's reading"
else
    _ai_tools_stop__read_live_cgroups 2>/dev/null
    if [[ "${live_cgroups[*]}" == "${SANDBOX_SLICE}" ]]; then
        pass "where the walk lists nothing and the slice reads live, the slice is the live set"
    else
        fail "a task below the pathname limit: the live set reads '${live_cgroups[*]}'"
    fi
fi
run_main true
if (( MAIN_STATUS == 0 )) \
        && grep -qxF "No agent session was identified. Some ${SANDBOX_USER} processes could not be matched to a service. Nothing was changed." <<< "${MAIN_OUTPUT}" \
        && grep -qE '^  unattributed cgroup +- +0 +- +-  \(service unknown\)$' <<< "${MAIN_OUTPUT}" \
        && ! grep -q 'No agent session is running' <<< "${MAIN_OUTPUT}"; then
    pass "processes of no known service are headed and marked as that, not as the account's own services"
else
    fail "the headline over a slice of unknown processes: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
printf 'populated 0\nfrozen 0\n' > "${SANDBOX_SLICE}/cgroup.events"
_ai_tools_stop__read_live_cgroups 2>/dev/null
if (( ${#live_cgroups[@]} == 0 )); then
    pass "control: with the slice's own reading empty the live set is empty"
else
    fail "an empty slice reads '${live_cgroups[*]}'"
fi

# EVERY LOOKUP STANDS AHEAD OF A ROUND'S FIRST KILL. The manager is asked about agent units alone, and the first unit it
# does not answer for ends the asking, so a hung manager costs one unit's timeouts and not one for each row.
point_at "${TESTDIR}/cgroup2h/user.slice/user-4242.slice" 4242
mkcg "${SANDBOX_SLICE}"; mkcg "${SANDBOX_SLICE}/user@4242.service"; mkcg "${SANDBOX_SLICE}/user@4242.service/init.scope" 440
for number in 61 62 63 64; do mkcg "${SANDBOX_SLICE}/user@4242.service/ai-tools-claude-code-${number}.service" "4${number}"; done
sync_events "${TESTDIR}/cgroup2h"
LOOKUPS="${TESTDIR}/lookups"; : > "${LOOKUPS}"
lookup_out="$( unit_working_directory() { printf '%s\n' "$1" >> "${LOOKUPS}"; return 1; }; run_main true; printf '%s' "${MAIN_OUTPUT}" )"
if [[ "$(grep -c . "${LOOKUPS}")" == 1 && "$(grep -cE '^  ai-tools-claude-code-6[1-4]\.service .* unknown$' <<< "${lookup_out}")" == 4 ]]; then
    pass "a manager that does not answer is asked once, and every session is listed as unknown"
else
    fail "an unanswering manager was asked for: $(tr '\n' ' ' < "${LOOKUPS}"); output: ${lookup_out}"
fi
: > "${LOOKUPS}"
lookup_out="$( unit_working_directory() { printf '%s\n' "$1" >> "${LOOKUPS}"; printf '/srv/p'; }; run_main true )"
if [[ "$(LC_ALL=C sort "${LOOKUPS}" | tr '\n' ' ')" == "ai-tools-claude-code-61.service ai-tools-claude-code-62.service ai-tools-claude-code-63.service ai-tools-claude-code-64.service " ]]; then
    pass "control: a manager that answers is asked for each agent unit, and for no other"
else
    fail "an answering manager was asked for: $(tr '\n' ' ' < "${LOOKUPS}")"
fi

# A CGROUP REMOVED WHILE IT IS READ IS EMPTY, since only an empty one can be removed. systemd removes a finished unit's
# cgroup at any moment, and a reading it interrupts answers live, as every failed read does.
point_at "${TESTDIR}/cgroup2i/user.slice/user-4242.slice" 4242
mkcg "${SANDBOX_SLICE}"; mkcg "${SANDBOX_SLICE}/gone.service" 450
gone_out="$( cgroup_is_live() { [[ "$1" == *.service ]] || return 1; rm -rf "$1"; return 0; }; _ai_tools_stop__list_live_cgroups )"
mkcg "${SANDBOX_SLICE}/gone.service" 450
kept_out="$( cgroup_is_live() { [[ "$1" == *.service ]]; }; _ai_tools_stop__list_live_cgroups )"
slice_out="$( cgroup_is_live() { rm -rf "$1"; return 0; }; live_cgroups=(); _ai_tools_stop__read_live_cgroups; printf '%s' "${#live_cgroups[@]}" )"
if [[ -z "${gone_out}" && "${kept_out}" == "${SANDBOX_SLICE}/gone.service" && "${slice_out}" == 0 ]]; then
    pass "a cgroup, or the slice, removed during its reading is not in the live set, and one still there is"
else
    fail "a cgroup removed during its reading: listed '${gone_out}', control '${kept_out}', slice set ${slice_out}"
fi

# WHAT COUNTS AS NO ANSWER. The real lookup runs over stubs of its two routes: neither printing a line is a manager
# that does not answer, and an empty property, an answer of the second route and a name that is a pattern are not.
# lookup_case <what> <expected status:calls:output> <first route's output> <second route's output> [<unit>]
lookup_case() {
    local got
    : > "${LOOKUPS}"
    got="$( timeout() { shift; "$@"; }
        systemctl() { printf 'call\n' >> "${LOOKUPS}"; printf '%s' "${first_route}"; }
        sudo() { printf 'call\n' >> "${LOOKUPS}"; printf '%s' "${second_route}"; }
        first_route="$3" second_route="$4" status=0
        printed="$(helper_unit_working_directory "${5:-ai-tools-claude-code-71.service}")" || status=$?
        printf '%s:%s:%s' "${status}" "$(grep -c call "${LOOKUPS}" || true)" "${printed}" )"
    if [[ "${got}" == "$2" ]]; then pass "$1"; else fail "$1: expected '$2', got '${got}'"; fi
}
lookup_case "neither route prints a line: no answer, after both were tried" "1:2:" "" ""
lookup_case "the first route answers, and the second is not asked" "0:1:/srv/p" "WorkingDirectory=/srv/p" ""
lookup_case "the second route answers where the first does not" "0:2:/srv/q" "" "WorkingDirectory=/srv/q"
lookup_case "an empty property is an answer" "0:1:" "WorkingDirectory=" ""
lookup_case "a name that is a pattern is not asked about, and is not a missing answer" "0:0:" "" "" 'ai-tools-0-no-match-*.service'

section "the rounds"

# THE FIXTURE'S KERNEL. A fixture pid is not a process, so what a kill does to a cgroup is played by a stub of the sleep
# each pass of the helper ends on: a cgroup whose cgroup.kill holds the `1` the kernel takes is emptied, unless its
# `resists` file still counts passes to survive, and one that is emptied starts the cgroup its `successor` file names,
# the session launched while the stop runs. The cgroups over it are then populated while one under them is,
# as the kernel reports them. Every main() here runs over a fixture slice, with the restore stubbed and recorded
# in a file, since run_main captures main() in a subshell. TRACE holds the reads of the live set, the kill passes
# and the restore in the order they were made.
RESTORE_CALLS="${TESTDIR}/restore-calls" RESTORE_STATUS=0
helper_restore_user_manager="$(declare -f restore_user_manager)"
TRACE="${TESTDIR}/trace"
restore_user_manager() { printf 'called\n' >> "${RESTORE_CALLS}"; printf 'restore\n' >> "${TRACE}"; return "${RESTORE_STATUS}"; }
eval "helper_read_live_cgroups() $(declare -f _ai_tools_stop__read_live_cgroups | tail -n +2)"
eval "helper_list_live_cgroups() $(declare -f _ai_tools_stop__list_live_cgroups | tail -n +2)"
# At the read a case names in HIDDEN_AT_READ the walk stays silent, as it does over a process that moves during it.
_ai_tools_stop__list_live_cgroups() {
    [[ "$(grep -c '^read$' "${TRACE}")" == "${HIDDEN_AT_READ:-}" ]] || helper_list_live_cgroups
}
# At the read a case names in EMPTIED_AT_READ as `<n> <dir>`, that cgroup ends on its own just ahead of it.
_ai_tools_stop__read_live_cgroups() {
    printf 'read\n' >> "${TRACE}"
    if [[ -n "${EMPTIED_AT_READ:-}" && "$(grep -c '^read$' "${TRACE}")" == "${EMPTIED_AT_READ%% *}" ]]; then
        printf 'populated 0\nfrozen 0\n' > "${EMPTIED_AT_READ#* }/cgroup.events"; : > "${EMPTIED_AT_READ#* }/cgroup.procs"
        settle_ancestors
    fi
    helper_read_live_cgroups
}
GRACE_CALLS="${TESTDIR}/grace-calls" KILL_CALLS="${TESTDIR}/kill-calls"
eval "helper_terminate_gracefully() $(declare -f terminate_gracefully | tail -n +2)"
terminate_gracefully() { printf '%s\n' "${1##*/}" >> "${GRACE_CALLS}"; helper_terminate_gracefully "$@"; }
eval "helper_kill_outright() $(declare -f kill_outright | tail -n +2)"
kill_outright() { printf '%s\n' "${1##*/}" >> "${KILL_CALLS}"; printf 'kill %s\n' "${1##*/}" >> "${TRACE}"; helper_kill_outright "$@"; }
# mk_session <dir> <pid> [<resists passes>] [<successor dir>] -- a live unit cgroup the fixture's kernel can end.
mk_session() {
    mkcg "$1" "$2"
    printf 'populated 1\nfrozen 0\n' > "$1/cgroup.events"
    : > "$1/cgroup.kill"
    printf '%s\n' "${3:-0}" > "$1/resists"
    [[ -z "${4:-}" ]] || printf '%s\n' "$4" > "$1/successor"
}
# settle_ancestors: report the slice and its app.slice populated while a unit of theirs is, unless a case pins
# the slice.
settle_ancestors() {
    local populated=0 dir
    for dir in "${SANDBOX_SLICE}"/app.slice/*/; do grep -qx 'populated 1' "${dir}cgroup.events" && populated=1; done
    printf 'populated %s\nfrozen 0\n' "${populated}" > "${SANDBOX_SLICE}/app.slice/cgroup.events"
    [[ -e "${SANDBOX_SLICE}/pinned" ]] || printf 'populated %s\nfrozen 0\n' "${populated}" > "${SANDBOX_SLICE}/cgroup.events"
}
sleep() {
    local dir unit passes successor
    printf 'sleep\n' >> "${TESTDIR}/sleeps"
    for dir in "${SANDBOX_SLICE}" "${SANDBOX_SLICE}"/*/ "${SANDBOX_SLICE}"/*/*/; do
        dir="${dir%/}"
        [[ "$(cat "${dir}/cgroup.kill" 2>/dev/null)" == 1 ]] || continue
        : > "${dir}/cgroup.kill"
        passes="$(< "${dir}/resists")"
        if (( passes )); then printf '%s\n' "$(( passes - 1 ))" > "${dir}/resists"; continue; fi
        : > "${dir}/cgroup.procs"; printf 'populated 0\nfrozen 0\n' > "${dir}/cgroup.events"; rm -f "${dir}/pinned"
        # The kernel takes the kill to every descendant.
        for unit in "${dir}"/*/ "${dir}"/*/*/; do
            : > "${unit}cgroup.procs"; printf 'populated 0\nfrozen 0\n' > "${unit}cgroup.events"
        done
        if [[ -s "${dir}/successor" ]]; then
            successor="$(< "${dir}/successor")"; rm -f "${dir}/successor"
            printf '%s\n' "$(fixture_pid 599)" > "${successor}/cgroup.procs"
            printf 'populated 1\nfrozen 0\n' > "${successor}/cgroup.events"
        fi
    done
    settle_ancestors
}
# begin_rounds_case <name> -- an empty fixture slice of its own for the case, the call records cleared.
begin_rounds_case() {
    point_at "${TESTDIR}/rounds-$1/user.slice/user-4242.slice" 4242
    mkcg "${SANDBOX_SLICE}"; mkcg "${SANDBOX_SLICE}/app.slice"
    rm -f "${RESTORE_CALLS}" "${GRACE_CALLS}" "${KILL_CALLS}" "${TRACE}"
    touch "${GRACE_CALLS}" "${KILL_CALLS}" "${TRACE}"; EMPTIED_AT_READ="" HIDDEN_AT_READ=""
}
# run_stop -- main() as a run that carried its answer, its output in MAIN_OUTPUT and its status in MAIN_STATUS.
# shellcheck disable=SC2034  # the request globals are read by the sourced helper's main()
run_stop() {
    DRY_RUN=false; ASSUME_YES=true; FORCE_KILL=false
    settle_ancestors
    set +e
    MAIN_OUTPUT="$(AI_TOOLS_MSG_PLAIN=1 main 2>&1)"
    MAIN_STATUS=$?
    set -e
    ASSUME_YES=false
}
unit_name() { printf 'ai-tools-claude-code-%s.service' "$1"; }
# expect_trace <what> <step>...: pass when the reads, the kill passes and the restore came in exactly this order.
expect_trace() {
    local what="$1" expected; shift
    expected="$(printf '%s\n' "$@")"
    if [[ "$(< "${TRACE}")" == "${expected}" ]]; then pass "${what}"
    else fail "${what}: the run went [$(tr '\n' ',' < "${TRACE}")]"
    fi
}
FIXTURE_WORKING_DIR[$(unit_name 51)]="${TESTDIR}/proj/alpha"
FIXTURE_WORKING_DIR[$(unit_name 52)]="${TESTDIR}/proj/beta"
FIXTURE_WORKING_DIR[$(unit_name 53)]="${TESTDIR}/proj/alpha-extra"

begin_rounds_case successor
second="${SANDBOX_SLICE}/app.slice/$(unit_name 52)"
mk_session "${second}" 520; : > "${second}/cgroup.procs"; printf 'populated 0\nfrozen 0\n' > "${second}/cgroup.events"
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 0 "${second}"
run_stop
if (( MAIN_STATUS == 0 )) \
        && grep -qE "^  KILLED     $(unit_name 51)  \(${TESTDIR}/proj/alpha\)  did not exit within 10s$" <<< "${MAIN_OUTPUT}" \
        && grep -qE "^  KILLED     $(unit_name 52)  \(${TESTDIR}/proj/beta\)  \(round 2, no grace period\)$" <<< "${MAIN_OUTPUT}" \
        && grep -qxF '  All sessions stopped. No live cgroups remained after 2 rounds.' <<< "${MAIN_OUTPUT}"; then
    pass "a cgroup live at the second read and not at the first is ended in round 2, its line names the round, and the run says how it ended, exit 0"
else
    fail "a session launched during the stop: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
if [[ "$(< "${GRACE_CALLS}")" == "$(unit_name 51)" ]]; then
    pass "round 2 does not give a grace period, and round 1 gave one"
else
    fail "the graceful pass ran over: $(tr '\n' ' ' < "${GRACE_CALLS}")"
fi
expect_trace "the read after round 1 finds the new cgroup, its kill pass runs, and the read after that is the last" \
    read "kill $(unit_name 51)" read "kill $(unit_name 52)" read restore
if [[ "$(grep -cxF "      atr projects handback ${TESTDIR}/proj/beta" <<< "${MAIN_OUTPUT}")" == 1 \
        && "$(grep -cxF "      atr projects handback ${TESTDIR}/proj/alpha" <<< "${MAIN_OUTPUT}")" == 1 ]]; then
    pass "a session ended in round 2 has its projects handback line beside the first round's"
else
    fail "the handback lines after round 2: ${MAIN_OUTPUT}"
fi

begin_rounds_case survivor
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 999
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 52)" 520
run_stop
if (( MAIN_STATUS == 1 )) && [[ "$(grep -cxF "$(unit_name 51)" "${KILL_CALLS}")" == 3 ]]; then
    pass "a cgroup live at every read ends the run at exit 1 after the third round"
else
    fail "a survivor: status ${MAIN_STATUS}, kill passes over: $(tr '\n' ' ' < "${KILL_CALLS}")"
fi
assert_msg MSG-W7D3 "${MAIN_OUTPUT}" "a cgroup live at every read is named under its code"
if grep -qF 'After the kill attempt, 1 of 2 cgroups still appeared active.' <<< "${MAIN_OUTPUT}" \
        && grep -qxF "  STILL UP   ${SANDBOX_SLICE}/app.slice/$(unit_name 51)" <<< "${MAIN_OUTPUT}" \
        && grep -qE "^  STILL UP   $(unit_name 51)  .*\(round 3\)$" <<< "${MAIN_OUTPUT}" \
        && ! grep -qE '^MSG-F9U5$|No live cgroups remained' <<< "${MAIN_OUTPUT}"; then
    pass "the message counts the last read's cgroups, names the one, and is not joined by the reappeared one's"
else
    fail "the survivor's message: ${MAIN_OUTPUT}"
fi
if grep -qxF "      atr projects handback ${TESTDIR}/proj/beta" <<< "${MAIN_OUTPUT}" \
        && ! grep -qF "atr projects handback ${TESTDIR}/proj/alpha" <<< "${MAIN_OUTPUT}"; then
    pass "a stop that exits 1 prints the handback line of the session it ended, and none for the one still live"
else
    fail "the handback lines beside a survivor: ${MAIN_OUTPUT}"
fi
expect_trace "beside a survivor the user manager is restored once, after the last read" \
    read "kill $(unit_name 51)" "kill $(unit_name 52)" read "kill $(unit_name 51)" read "kill $(unit_name 51)" read restore

begin_rounds_case slow
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 6
run_stop
if (( MAIN_STATUS == 0 )) && grep -qE "^  STILL UP   $(unit_name 51)  \(${TESTDIR}/proj/alpha\)$" <<< "${MAIN_OUTPUT}" \
        && grep -qE "^  KILLED     $(unit_name 51)  .*\(round 2, no grace period\)$" <<< "${MAIN_OUTPUT}"; then
    pass "a session that outlives round 1 and ends in round 2 leaves exit 0"
else
    fail "a session that outlived round 1: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi

# THE VERDICT IS THE LAST READ'S AND NOT THE LAST RESULT LINE'S. The session outlives every kill pass and ends on its
# own just ahead of a read: the second one, after round 1 alone, and the last one, after the bound.
for gone_at in 2 4; do
    begin_rounds_case "gone-at-${gone_at}"
    mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 999
    EMPTIED_AT_READ="${gone_at} ${SANDBOX_SLICE}/app.slice/$(unit_name 51)"
    run_stop
    if (( MAIN_STATUS == 0 )) && grep -qE "^  STILL UP   $(unit_name 51)  \(${TESTDIR}/proj/alpha\)$" <<< "${MAIN_OUTPUT}" \
            && [[ "$(grep -c . "${KILL_CALLS}")" == "$(( gone_at - 1 ))" ]] \
            && grep -qxF "      atr projects handback ${TESTDIR}/proj/alpha" <<< "${MAIN_OUTPUT}" \
            && ! grep -qxE 'MSG-(W7D3|F9U5)' <<< "${MAIN_OUTPUT}"; then
        pass "a session reported STILL UP and gone at read ${gone_at} leaves exit 0 and has its handback line"
    else
        fail "a session gone at read ${gone_at}: status ${MAIN_STATUS}, kills $(grep -c . "${KILL_CALLS}"), output: ${MAIN_OUTPUT}"
    fi
done
EMPTIED_AT_READ=""

# A PROCESS THE WALK MISSES IS THE SLICE'S. The slice reads populated while no cgroup under it does, which is
# what a process that moves between two cgroups during the walk leaves. The slice is then ended as a whole, and one
# that does not end is the survivor: an empty listing is not exit 0 by itself.
for resists in 0 999; do
    begin_rounds_case "missed-${resists}"
    printf 'populated 1\nfrozen 0\n' > "${SANDBOX_SLICE}/cgroup.events"
    : > "${SANDBOX_SLICE}/pinned"; : > "${SANDBOX_SLICE}/cgroup.kill"; printf '%s\n' "${resists}" > "${SANDBOX_SLICE}/resists"
    run_stop
    if (( resists == 0 && MAIN_STATUS == 0 )) && [[ "$(< "${KILL_CALLS}")" == "${SANDBOX_SLICE##*/}" ]]; then
        pass "a slice that reads live under an empty listing is ended as a whole, exit 0"
    elif (( resists && MAIN_STATUS == 1 )) && grep -qxF MSG-W7D3 <<< "${MAIN_OUTPUT}" \
            && grep -qxF "  STILL UP   ${SANDBOX_SLICE}" <<< "${MAIN_OUTPUT}"; then
        pass "a slice that stays live under an empty listing ends the run at exit 1, named"
    else
        fail "a live slice under an empty listing (resists ${resists}): status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
    fi
done

# The same with a session in the slice: it outlives round 1, and the walk misses it at the read a case names. Missed
# at the second read, the slice's own kill ends it; missed at the last one, it is still live and the run says so.
begin_rounds_case hidden-second
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 5
: > "${SANDBOX_SLICE}/cgroup.kill"; printf '0\n' > "${SANDBOX_SLICE}/resists"; HIDDEN_AT_READ=2
run_stop
expect_trace "a session the second read misses is ended through the slice" \
    read "kill $(unit_name 51)" read "kill ${SANDBOX_SLICE##*/}" read restore
if (( MAIN_STATUS == 0 )) && grep -qx 'populated 0' "${SANDBOX_SLICE}/app.slice/$(unit_name 51)/cgroup.events" \
        && [[ "$(grep -cxF "      atr projects handback ${TESTDIR}/proj/alpha" <<< "${MAIN_OUTPUT}")" == 1 ]]; then
    pass "the session is ended by the slice's kill, exit 0, with its handback line once"
else
    fail "a session the second read missed: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
begin_rounds_case hidden-last
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 51)" 510 999; HIDDEN_AT_READ=4
run_stop
if (( MAIN_STATUS == 1 )) && grep -qxF "  UNEXPECTED ${SANDBOX_SLICE}" <<< "${MAIN_OUTPUT}"; then
    pass "a session the last read misses is still live in the slice, exit 1"
else
    fail "a session the last read missed: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
HIDDEN_AT_READ=""

begin_rounds_case late
for number in 54 53 52; do
    next="${SANDBOX_SLICE}/app.slice/$(unit_name "$(( number + 1 ))")"
    mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name "${number}")" 500 0 "${next}"
    : > "${SANDBOX_SLICE}/app.slice/$(unit_name "${number}")/cgroup.procs"
    printf 'populated 0\nfrozen 0\n' > "${SANDBOX_SLICE}/app.slice/$(unit_name "${number}")/cgroup.events"
done
mk_session "${SANDBOX_SLICE}/app.slice/$(unit_name 55)" 550
: > "${SANDBOX_SLICE}/app.slice/$(unit_name 55)/cgroup.procs"
printf 'populated 0\nfrozen 0\n' > "${SANDBOX_SLICE}/app.slice/$(unit_name 55)/cgroup.events"
printf '%s\n' "$(fixture_pid 520)" > "${SANDBOX_SLICE}/app.slice/$(unit_name 52)/cgroup.procs"
printf 'populated 1\nfrozen 0\n' > "${SANDBOX_SLICE}/app.slice/$(unit_name 52)/cgroup.events"
run_stop
if (( MAIN_STATUS == 1 )) && grep -qE "$(unit_name 54) .* \(round 3, no grace period\)" <<< "${MAIN_OUTPUT}" \
        && grep -qxF "  UNEXPECTED ${SANDBOX_SLICE}/app.slice/$(unit_name 55)" <<< "${MAIN_OUTPUT}" \
        && ! grep -qxF MSG-W7D3 <<< "${MAIN_OUTPUT}" && ! grep -qxF "$(unit_name 55)" "${KILL_CALLS}"; then
    pass "a cgroup the last read meets first is reported as unexpected, and the run exits 1"
else
    fail "a cgroup met at the last read: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
assert_msg MSG-F9U5 "${MAIN_OUTPUT}" "a cgroup the last read meets first is named under its code"

# A LIVE CGROUP NO PID IS LISTED FOR DOES NOT READ AS ENDED. Neither pass can signal a process in it and the fixture
# has no cgroup.kill, so what is left is the liveness read, which still holds.
begin_rounds_case unlisted
unlisted="${SANDBOX_SLICE}/app.slice/$(unit_name 51)"
mkcg "${unlisted}"; rm -f "${unlisted}/cgroup.procs"; mkdir "${unlisted}/cgroup.procs"
printf '%s\n' "$(fixture_pid 510)" > "${unlisted}/cgroup.threads"
printf 'populated 1\nfrozen 0\n' > "${unlisted}/cgroup.events"
outcome="$(FORCE_KILL=false; end_session "${unlisted}")"
if [[ "${outcome}" == alive ]]; then
    pass "end_session over a live cgroup without a listed pid prints alive"
else
    fail "end_session over a live cgroup without a listed pid printed '${outcome}'"
fi

run_stop
if (( MAIN_STATUS == 1 )) && grep -qxF MSG-W7D3 <<< "${MAIN_OUTPUT}" \
        && grep -qxF "  STILL UP   ${unlisted}" <<< "${MAIN_OUTPUT}" && [[ "$(tail -n 1 "${TRACE}")" == restore ]]; then
    pass "a run over a live cgroup without a listed pid reaches its verdict, exit 1"
else
    fail "a run over a live cgroup without a listed pid: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
# An exiting process can leave cgroup.procs before `populated` falls, so an empty list over a live reading takes one
# more second: the session ended on SIGTERM, and its line does not say it was killed.
exiting="${SANDBOX_SLICE}/app.slice/$(unit_name 52)"
mkcg "${exiting}"; printf 'populated 1\nfrozen 0\n' > "${exiting}/cgroup.events"
: > "${KILL_CALLS}"; : > "${TESTDIR}/exiting-sleeps"
outcome="$(sleep() { printf 'slept %s\n' "$1" >> "${TESTDIR}/exiting-sleeps"; printf 'populated 0\nfrozen 0\n' > "${exiting}/cgroup.events"; }
    FORCE_KILL=false; end_session "${exiting}")"
if [[ "${outcome}" == terminated && "$(< "${TESTDIR}/exiting-sleeps")" == "slept 1" && ! -s "${KILL_CALLS}" ]]; then
    pass "a cgroup whose last process is exiting takes one more second and is terminated, not killed"
else
    fail "end_session over a cgroup whose last process is exiting printed '${outcome}', slept [$(tr '\n' ' ' < "${TESTDIR}/exiting-sleeps")], kill passes [$(tr '\n' ' ' < "${KILL_CALLS}")]"
fi

section "the user manager's restore"

begin_rounds_case empty
run_stop
if (( MAIN_STATUS == 0 )) && [[ "$(cat "${RESTORE_CALLS}" 2>/dev/null)" == called ]] \
        && grep -q '^  started    user@4242\.service ' <<< "${MAIN_OUTPUT}"; then
    pass "a run over an empty slice starts the user manager once, and says so"
else
    fail "an empty slice: status ${MAIN_STATUS}, restore '$(cat "${RESTORE_CALLS}" 2>/dev/null)', output: ${MAIN_OUTPUT}"
fi
rm -f "${RESTORE_CALLS}"
run_main true
if (( MAIN_STATUS == 0 )) && [[ ! -e "${RESTORE_CALLS}" ]]; then
    pass "a dry run over the same slice does not start it"
else
    fail "a dry run over an empty slice: status ${MAIN_STATUS}, restore called: $([[ -e "${RESTORE_CALLS}" ]] && echo yes || echo no)"
fi
# The real restore, over a systemctl that fails: the run stays at 0, the warning names the command, and the text
# does not say that sessions were stopped, since none was.
eval "${helper_restore_user_manager}"
systemctl() { return 1; }
timeout()   { shift; "$@"; }
run_stop
if (( MAIN_STATUS == 0 )) \
        && grep -qxF '    sudo systemctl reset-failed user@4242.service; sudo systemctl start user@4242.service' <<< "${MAIN_OUTPUT}" \
        && ! grep -qE 'sessions were stopped|^  started ' <<< "${MAIN_OUTPUT}"; then
    pass "a restore that fails over an empty slice leaves exit 0 and names the command"
else
    fail "a failed restore over an empty slice: status ${MAIN_STATUS}, output: ${MAIN_OUTPUT}"
fi
assert_msg MSG-W8C6 "${MAIN_OUTPUT}" "the manager that did not come back is named under its code"
# A command stays one line under the frame, which wraps every line handed to it.
boxed_out="$(AI_TOOLS_MSG_BOX=1 restore_user_manager 2>&1)" || true
if grep -q '^#.*MSG-W8C6' <<< "${boxed_out}" \
        && grep -qxF '    sudo systemctl reset-failed user@4242.service; sudo systemctl start user@4242.service' <<< "${boxed_out}"; then
    pass "the command is on one line of its own where the message is framed"
else
    fail "the framed message's command: ${boxed_out}"
fi
unset -f systemctl timeout sleep
# Stubbed again, so no later case of this file reaches the host's service manager.
restore_user_manager() { printf 'called\n' >> "${RESTORE_CALLS}"; return 0; }

section "the handback lines"

# A PATH IS ONE WORD OF ITS LINE, AND READS BACK TO ITSELF. The working directory is the account's word, so it can hold
# a space, a letter outside ASCII or an escape sequence. A shell reads the printed word back; the line is printable
# ASCII, so an escape does not reach the terminal.
for handback_path in "/work/český projekt" $'/work/a\e[31mb' "/work/it's \$(here)" /work/plain; do
    handback_out="$(print_reclaim_guidance "${handback_path}")"
    handback_word="$(sed -n 's/^      atr projects handback //p' <<< "${handback_out}")"
    handback_read=()
    eval "handback_read=( ${handback_word} )" 2>/dev/null || true
    if [[ "${#handback_read[@]}" -eq 1 && "${handback_read[0]}" == "${handback_path}" ]] \
            && ! LC_ALL=C grep -q '[^[:print:]]' <<< "${handback_out}"; then
        pass "the handback line for $(printf '%q' "${handback_path}") is printable ASCII and one word that reads back to the path"
    else
        fail "the handback line for $(printf '%q' "${handback_path}") reads: $(printf '%q' "${handback_word}")"
    fi
done

# ── The confirmation, which is inverted on purpose ────────────────────────────────────────────
section "confirmation"

# INVERSION 2 (see the helper's header): every other destructive verb defaults NO, because not acting is the safe
# outcome. For a stop, DECLINING is the failure -- so a piped run, a cron job, an absent renderer and a bare Enter all
# proceed, and only a deliberate `n` stops the stop.
#
# unattended_confirm <arg...> -- drive confirm_stop under `setsid`, which removes the controlling terminal: that is
# the shape of every unattended run, and the one a default-NO prompt would silently turn into `nothing was stopped`.
# The sub-shell's STDERR IS CAPTURED, not discarded -- discarding it once turned a shell that aborted outright
# under `set -u` into a result line reading "the confirmation declined", which named neither the abort nor the line it
# happened on.
unattended_confirm() {
    setsid bash -c '
        source "$1" 2>/dev/null || true
        CALLER="$2"; shift 2
        confirm_stop "$@" </dev/null
        printf "status=%s" "$?"' _ "${STOP_HELPER}" "${PROJECTS_USER}" "$@" </dev/null 2>&1 || true
}

consent_out="$(unattended_confirm 1 0)"
if [[ "${consent_out}" == *"status=0"* ]]; then
    pass "with no terminal to ask, the confirmation PROCEEDS -- a stop that declines unattended failed"
else
    fail "unattended confirmation did not proceed: ${consent_out}"
fi

# NOR MAY A CALLER'S SLIP ABANDON ONE. Under `set -u` an argument the caller did not pass aborts the shell where it is
# read -- in a real run that is after the table is printed and before anything is signalled, i.e. a stop that was asked
# for and did not happen. The counts are defaulted for exactly that reason (inverted convention 1), so a short call
# still reaches an answer.
consent_out="$(unattended_confirm 1)"
if [[ "${consent_out}" == *"status=0"* ]]; then
    pass "a confirmation missing a count still answers, rather than abandoning the stop"
else
    fail "a missing count abandoned the confirmation: ${consent_out}"
fi

# THE QUESTION NAMES THE WHOLE SLICE. The sweep ends every process in the account's slice, so the question says so, led
# by the agent sessions or, where none is listed, the steps run as the account. Each shape is asserted whole
# against the counts it was given, so a branch that names a class that is not there fails here. With neither running, it
# adds that the user manager is restarted.
check_question() {
    local asked
    asked="$(_ai_tools_stop__format_question "$1" "$2" 2>&1)" || true
    if [[ "${asked}" == "$3" ]]; then
        pass "$1 session(s) + $2 step(s) is asked as: '$3'"
    else
        fail "the question for $1 session(s) + $2 step(s): '${asked}'"
    fi
}
check_question 2 0 "Stop the 2 agent session(s) and every process in the ${SANDBOX_USER} account's slice?"
check_question 2 1 "Stop the 2 agent session(s) and every process in the ${SANDBOX_USER} account's slice?"
check_question 0 1 "Stop the 1 step(s) run as the ${SANDBOX_USER} account and every process in the ${SANDBOX_USER} account's slice?"
check_question 0 0 "Stop all processes in the ${SANDBOX_USER} account's slice and restart its user manager?"

# THE TRAIL NAMES HOW A STOP WAS CONSENTED TO, and the answer is the same with msg.lib.sh and without it. Each case runs
# confirm_stop in a shell of its own, with the logger's fields recorded in a file and the library's `confirm:` audit
# line in a log directory of the case's own, where that line shows that the library was asked. A terminal is
# a pseudo-terminal from script(1); without one, setsid removes the controlling terminal.
CONSENT_DRIVER="${TESTDIR}/consent-driver.sh" CONSENT_RECORD="${TESTDIR}/consent-record"
cat > "${CONSENT_DRIVER}" <<'DRIVER'
source "$1" 2>/dev/null || true
[[ "$2" == library ]] || unset -f ai_tools_msg__confirm
# shellcheck disable=SC2034  # read by the sourced helper
CALLER=consent-case ASSUME_YES="$3"
eval "log_event() { printf 'log: %s\n' \"\$*\" >> $(printf '%q' "$4"); }"
confirm_stop 1 0
printf 'status=%s\n' "$?" >> "$4"
DRIVER
# run_consent <library|no-library> <--yes given?> <typed|-> [<name=value>...] -- run one case, `-` without a terminal
# and any other value typed on one, its record in consent_record, the library's audit lines in consent_audit
# and what reached the terminal in consent_terminal.
run_consent() {
    local library="$1" yes_flag="$2" typed="$3" log_dir="${TESTDIR}/consent-log"; shift 3
    local -a command=(env "AI_TOOLS_LOG_DIR=${log_dir}" "$@"
        bash "${CONSENT_DRIVER}" "${HELPER_COPY}" "${library}" "${yes_flag}" "${CONSENT_RECORD}")
    rm -rf "${log_dir}"; mkdir "${log_dir}"; : > "${CONSENT_RECORD}"
    if [[ "${typed}" == - ]]; then
        consent_terminal="$(setsid -w "${command[@]}" </dev/null 2>&1)" || true
    else
        consent_terminal="$(printf '%s' "${typed}" | script -qec "$(printf '%q ' "${command[@]}")" /dev/null 2>&1)" || true
    fi
    consent_record="$(< "${CONSENT_RECORD}")"
    # /dev/null leads the list: the helper sets nullglob, and `cat` without an argument would wait on stdin.
    consent_audit="$(cat /dev/null "${log_dir}"/* | grep -F 'confirm:' || true)"
}
# expect_consent <what> <consent field|declined> <audit answer|-> -- judge the last case: the recorded field with status
# 0, or status 1 and no field for a decline; and the library's audit line naming that answer, `-` for no line.
expect_consent() {
    local what="$1" expected="$2" answer="$3" problem=""
    if [[ "${expected}" == declined ]]; then
        [[ "${consent_record}" == "status=1" ]] || problem="the record reads"
    elif [[ "${consent_record}" != *"AI_TOOLS_CONSENT=${expected}"$'\n'"status=0" ]]; then
        problem="the record reads"
    fi
    if [[ "${answer}" == - ]]; then [[ -z "${consent_audit}" ]] || problem+=" an audit line was written"
    elif [[ "${consent_audit}" != *"(${answer})"* ]]; then problem+=" the audit line does not read (${answer})"
    fi
    if [[ -z "${problem}" ]]; then pass "${what}"
    else fail "${what}: ${problem} [${consent_record//$'\n'/ | }], audit [${consent_audit}]"
    fi
}
for library in library no-library; do
    run_consent "${library}" true -
    expect_consent "${library}: --yes records flag, without asking" flag -
    run_consent "${library}" false - AI_TOOLS_ASSUME_YES=1
    expect_consent "${library}: AI_TOOLS_ASSUME_YES=1 records flag, without asking" flag -
    run_consent "${library}" false -
    expect_consent "${library}: no terminal records no-tty, without asking" no-tty -
done
if ! command -v script >/dev/null 2>&1; then
    skip "the consent a terminal gives" "script(1) is absent, so no pseudo-terminal can be opened"
else
    run_consent library false $'\n'
    expect_consent "library: Enter on a terminal records prompt, and the audit line says the default answered" prompt default
    run_consent library false $'y\n'
    expect_consent "library: a typed y records prompt, and the audit line says it was answered" prompt answered
    run_consent library false $'n\n'
    expect_consent "library: a typed n declines" declined answered
    for typed in $'\n' $'y\n'; do
        run_consent no-library false "${typed}"
        expect_consent "no-library: $(printf '%q' "${typed}") on a terminal records fallback-prompt" fallback-prompt -
        # A question no one can read is not consent to it: the prompt has to reach the terminal.
        if [[ "${consent_terminal}" == *"Stop the 1 agent session(s) and every process in the "*" account's slice? [Y/n] (default: Yes): "* ]]; then
            pass "no-library: the question is shown on the terminal"
        else
            fail "no-library: the question did not reach the terminal: '$(printf '%q' "${consent_terminal}")'"
        fi
    done
    run_consent no-library false $'n\n'
    expect_consent "no-library: a typed n declines" declined -
fi

# And a deliberate decline stops the stop, at exit 6 -- the code ai-tools(1) reserves for an operator's explicit
# decline, apart from 4 (findings) and 5 (the helper could not run) -- with no process signalled. The `n` is typed
# on a pseudo-terminal, over the fixture slice, in a shell of its own: main() reads the answer the way a run does.
DECLINE_DRIVER="${TESTDIR}/decline-driver.sh"
cat > "${DECLINE_DRIVER}" <<'DRIVER'
source "$1" 2>/dev/null || true
# shellcheck disable=SC2034  # read by the sourced helper's main()
SANDBOX_SLICE="$2" MANAGER_SERVICE="$2/user@4242.service" SANDBOX_UID=4242 CALLER=decline-case
# shellcheck disable=SC2034
DRY_RUN=false ASSUME_YES=false FORCE_KILL=false
unit_working_directory() { :; }
restore_user_manager() { printf 'restore called\n'; }
end_session() { printf 'end_session called\n' >&2; printf 'alive'; }
kill_outright() { printf 'kill_outright called\n' >&2; return 1; }
main
exit $?
DRIVER
if ! command -v script >/dev/null 2>&1; then
    skip "a deliberate decline stops the stop" "script(1) is absent, so no pseudo-terminal can be opened"
else
    decline_status=0
    decline_out="$(printf 'n\n' | script -qec "$(printf '%q ' env AI_TOOLS_MSG_PLAIN=1 bash "${DECLINE_DRIVER}" "${HELPER_COPY}" "${CG2}")" \
        /dev/null 2>&1)" || decline_status=$?
    # The question ends without a line feed, so the line after it starts on the question's.
    decline_out="${decline_out//$'\r'/}"; decline_out="${decline_out//"(default: Yes): "/$'\n'}"
    if (( decline_status == 6 )) && ! grep -qE 'end_session called|kill_outright called' <<< "${decline_out}"; then
        pass "a deliberate decline stops the stop (exit 6), and no session is ended"
    else
        fail "decline: expected exit 6 and no ended session, got ${decline_status}: ${decline_out}"
    fi
    if ! grep -q 'restore called' <<< "${decline_out}"; then
        pass "a declined stop does not start the user manager"
    else
        fail "a declined stop started the user manager: ${decline_out}"
    fi
    assert_msg MSG-J3U9 "${decline_out}" "the decline says nothing was stopped, through the notice emitter"
fi

# Every one of those outcomes is in the trail. An operator ending another operator's work, and a stop that was asked
# for and did not happen, are both things the record must show -- so the file sink is asserted here rather
# than only the terminal output. (The suite redirects it away from the production /var/log/ai-tools.)
stop_log="${AI_TOOLS_LOG_DIR}/stop.log"
if [[ -s "${stop_log}" ]] \
        && grep -q "requested stop" "${stop_log}" \
        && grep -q "declined the stop" "${stop_log}"; then
    pass "the request, the refusals and the decline are all recorded in the trail"
else
    fail "the trail is missing one of request/refusal/decline: $(tail -5 "${stop_log}" 2>&1)"
fi

# ── The two-branch emitters ───────────────────────────────────────────────────────────────────
section "emitters"

# THE FALLBACK BRANCH IS THE ONE NO OTHER CASE HERE REACHES. msg.lib.sh is deployed, so every refusal above rendered
# through the library; this helper's emitters carry a second branch for the host where it did not load at all,
# and that branch is where a searchable token matters most -- there is no renderer left to put one in a box title. So it
# is driven with the library's emitters removed from the shell, which is what an absent msg.lib.sh leaves behind.
#
# The prefix is asserted with the code, because the two answer different questions: the code names the situation,
# `ai-tools-stop: ` names the component that raised it, and a branch that dropped either would still print a line
# that reads like a message. Each driving line is marked `ref-index: ignore`: it carries the emit-call shape
# the reference index reads as a code's DEFINITION, and a fixture that drove a real emitter would register a second
# definition of a code the helper already defines. The assertions under it cite the codes.
fallback_out="$( { unset -f ai_tools_msg__error ai_tools_msg__warn ai_tools_msg__notice
    say_error  MSG-Z5W3 "the error line"     # ref-index: ignore
    say_warn   MSG-W8C6 "the warning line"   # ref-index: ignore
    say_notice MSG-J3U9 "the notice line"; } 2>&1 )"   # ref-index: ignore
assert_msg MSG-Z5W3 "${fallback_out}" "the fallback error renders its code on a line of its own"
assert_msg MSG-W8C6 "${fallback_out}" "the fallback warning renders its code on a line of its own"
assert_msg MSG-J3U9 "${fallback_out}" "the fallback notice renders its code on a line of its own"
if grep -qxF 'ai-tools-stop: the error line'   <<< "${fallback_out}" \
        && grep -qxF 'ai-tools-stop: the warning line' <<< "${fallback_out}"; then
    pass "the fallback message keeps the emitter's component prefix, whole and on one line"
else
    fail "fallback prefix wrong: $(tr '\n' '|' <<< "${fallback_out}")"
fi
# The notice goes to stdout unprefixed: it reports an outcome rather than a fault, and the two emitters that do report
# one are the ones that name the component.
if grep -qxF 'the notice line' <<< "${fallback_out}"; then
    pass "the fallback notice stays unprefixed, as it is on the library branch"
else
    fail "fallback notice wrong: $(tr '\n' '|' <<< "${fallback_out}")"
fi
# An uncoded call is unchanged, so a component takes codes one emit site at a time.
uncoded_out="$( { unset -f ai_tools_msg__error; say_error "no code here"; } 2>&1 )"
if [[ "${uncoded_out}" == 'ai-tools-stop: no code here' ]]; then
    pass "an uncoded emit is byte-identical to what it printed before codes existed"
else
    fail "uncoded emit changed: $(tr '\n' '|' <<< "${uncoded_out}")"
fi

# A refusal that hands a command to the reader states the condition in the frame and prints the command on a line of its
# own under it, since the frame wraps every line it is given. Each is rendered in a fresh shell with the box forced
# and the alert width set ahead of the library's load, which is the checkout's where none is installed, and the command
# is held to one exact line after the frame's last: a search for its text alone passes over a command that happened
# to fit a line of the frame. render_stop_refusal <stubs> <function> : print what the refusal <function> reaches prints
# with <stubs> defined, then its exit status on a line.
render_stop_refusal() {
    local status=0
    env -u SUDO_USER -u SUDO_UID AI_TOOLS_MSG_BOX=1 AI_TOOLS_MSG_ALERT_WIDTH=46 bash -c '
        # shellcheck source=/dev/null
        [[ -r /usr/local/lib/ai-tools/msg.lib.sh ]] || source "$4"
        # shellcheck source=/dev/null
        source "$1"; log_event() { :; }; CALLER=root; eval "$2"; "$3"' _ "${HELPER_COPY}" "$1" "$2" \
        "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/src/usr/local/lib/ai-tools/msg.lib.sh" 2>&1 || status=$?
    printf 'exit %s\n' "${status}"
}
# assert_framed_refusal <command> <code> <output> : pass where <output> ends on exit 5, a frame line carries <code>,
# and the one line holding <command> follows the frame's last line and holds the command alone. The command comes first,
# so the reference index reads the code as a citation.
assert_framed_refusal() {
    local command_line="$1" code="$2" output="$3" last_frame_line command_lines
    last_frame_line="$(grep -n '^#' <<< "${output}" | tail -n 1 | cut -d: -f1 || true)"
    command_lines="$(grep -nF -- "${command_line}" <<< "${output}" || true)"
    if [[ "$(tail -n 1 <<< "${output}")" == "exit 5" ]] && grep -qE "^#.*ERROR ${code}" <<< "${output}" \
            && [[ "${command_lines}" == "${command_lines%%:*}:    ${command_line}" ]] \
            && (( ${command_lines%%:*} > ${last_frame_line:-0} )); then
        pass "${code} exits 5, states its condition in the frame and prints '${command_line}' on one line under it"
    else
        fail "${code}: '${command_line}' is not one line under the frame at exit 5: $(tr '\n' '|' <<< "${output}")"
    fi
}
# The account as the copy names it, which is the unsubstituted token where the copy is the checkout's.
# shellcheck disable=SC2016  # the fresh shell expands this
sandbox_user="$(bash -c 'source "$1"; printf "%s" "${SANDBOX_USER}"' _ "${HELPER_COPY}" 2>/dev/null || true)"
# shellcheck disable=SC2016  # the fresh shell expands these
{
assert_framed_refusal "atr stop" MSG-Z5W3 "$(render_stop_refusal 'id() { echo 1000; }' resolve_run_context)"
assert_framed_refusal "atr admin system bootstrap" MSG-Q9Y2 \
    "$(render_stop_refusal 'id() { [[ "$*" == -u ]] && { echo 0; return 0; }; return 1; }' resolve_run_context)"
assert_framed_refusal "sudo systemctl --user -M ${sandbox_user}@.host list-units" MSG-K2T7 \
    "$(render_stop_refusal 'cgroup2_mount() { return 1; }' resolve_cgroup_layout)"
}

# ── Usage contract ────────────────────────────────────────────────────────────────────────────
section "usage"

# WHERE THE LINE IS, AND WHY IT IS EXACTLY HERE. A refusal is safe to drive as a command: it exits inside
# parse_command_line, before any privilege check or host resolution, at any uid. An ACCEPTANCE is not. Anything
# that parses cleanly goes on to resolve the real host and reach main(), which enumerates the SANDBOX ACCOUNT'S OWN
# SLICE -- so running the accepted forms here would, as root, list every live session on the machine and prompt
# to terminate them, defaulting to YES. In a suite that `install.sh` runs as its verification phase, that is an install
# that hangs on a terminal read and one keystroke away from ending every session on the host.
#
# So acceptance is asserted at the PARSER, which is the thing being claimed about: it does not touch host state
# and does not require privilege. The live command belongs to tests/manual/verify-live-flows.sh, behind its opt-in drill
# flag, which is the only place a real stop is ever issued.
#
# A subshell per call, because parse_command_line exits on a refusal and marks its globals readonly on success.
parse_status() { ( parse_command_line "$@" ) >/dev/null 2>&1; printf '%s' "$?"; }

if [[ "$(parse_status)" == "0" ]]; then
    pass "no argument parses cleanly -- it is THE documented form, not a usage error"
else
    fail "no argument was rejected by the parser (status $(parse_status))"
fi
# `--all` is accepted and inert, so a script that spells the intent out is never refused for being explicit -- and it
# must not turn into a second mode by accident: it sets none of the three flags.
if [[ "$(parse_status --all)" == "0" ]]; then
    pass "--all parses cleanly and is inert"
else
    fail "--all was rejected by the parser (status $(parse_status --all))"
fi
inert_check="$( ( DRY_RUN=false ASSUME_YES=false FORCE_KILL=false; parse_command_line --all; printf '%s|%s|%s' "${DRY_RUN}" "${ASSUME_YES}" "${FORCE_KILL}" ) 2>/dev/null )"
if [[ "${inert_check}" == "false|false|false" ]]; then
    pass "--all sets no flag of its own, so it cannot become a second mode"
else
    fail "--all changed the request: ${inert_check}"
fi

# Refusals ARE driven as a command, end to end against the deployed artifact, because each one exits inside the parser
# and can never reach the host.
run_helper() {
    set +e
    HELPER_OUTPUT="$(bash "${STOP_HELPER}" "$@" 2>&1)"
    HELPER_STATUS=$?
    set -e
}
run_helper --bogus
if (( HELPER_STATUS == 2 )); then
    pass "an unknown option exits 2"
else
    fail "unknown option: expected exit 2, got ${HELPER_STATUS}: ${HELPER_OUTPUT}"
fi
# The code is the CLI's: an unrecognised option to this command is ONE situation, met at whichever side the operator
# reached, so both refusals carry the same token to search for.
assert_msg MSG-B7K4 "${HELPER_OUTPUT}" "the helper's unknown-option refusal carries the CLI's code"
# A PATH IS REFUSED, NOT IGNORED. Accepting it and terminating everything anyway would invert what the operator asked
# for, in the destructive direction; and refusing keeps `stop <path>` free to mean something narrower later
# without an existing command line silently changing meaning. The refusal has to NAME the alternatives, or it is a dead
# end
# mid-incident.
run_helper /some/project
if (( HELPER_STATUS == 2 )) && grep -q '/exit' <<< "${HELPER_OUTPUT}"; then
    pass "a path exits 2 and the refusal names /exit as the way to end one session"
else
    fail "a path: expected exit 2 naming /exit, got ${HELPER_STATUS}: ${HELPER_OUTPUT}"
fi
assert_msg MSG-A3M9 "${HELPER_OUTPUT}" "the twinned refusal carries the same code the CLI's half prints"
run_helper --all /some/project
if (( HELPER_STATUS == 2 )); then
    pass "a path is refused even beside --all"
else
    fail "--all with a path: expected exit 2, got ${HELPER_STATUS}: ${HELPER_OUTPUT}"
fi
# The one accepted form driven as a command, and ONLY unprivileged -- that is what makes it safe. Non-root, the helper
# exits 5 at its root check, which is still before resolve_cgroup_layout and main(), so the real slice
# is never enumerated. A root run drops to the projects user for this line rather than skipping it. Do not run it
# as root: as root this exact line reaches main() and prompts to terminate every session on the host.
if [[ "${EUID}" -ne 0 ]]; then
    run_helper --all --dry-run
    if (( HELPER_STATUS == 5 )); then
        pass "a non-root invocation is refused with the broken-tool code (5), not a stop code"
    else
        fail "non-root: expected exit 5, got ${HELPER_STATUS}: ${HELPER_OUTPUT}"
    fi
    assert_msg MSG-Z5W3 "${HELPER_OUTPUT}" "the root refusal names its situation by code"
elif ! can_drop_privilege; then
    skip "a non-root invocation is refused" "runuser unavailable to drive the helper unprivileged"
else
    set +e
    HELPER_OUTPUT="$(as_projects_user bash "${HELPER_COPY}" --all --dry-run 2>&1)"
    HELPER_STATUS=$?
    set -e
    if (( HELPER_STATUS == 5 )); then
        pass "a non-root invocation is refused with the broken-tool code (5), not a stop code (driven as ${PROJECTS_USER})"
    else
        fail "non-root (as ${PROJECTS_USER}): expected exit 5, got ${HELPER_STATUS}: ${HELPER_OUTPUT}"
    fi
    assert_msg MSG-Z5W3 "${HELPER_OUTPUT}" "the root refusal names its situation by code (driven as ${PROJECTS_USER})"
fi

finish
