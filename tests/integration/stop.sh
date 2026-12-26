#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/integration/stop.sh
# Integration test for the session-stop helper (ai-tools-stop): the kill path itself, driven against REAL processes
# in a REAL cgroup, on the running kernel.
#
# WHAT THIS COVERS THAT THE UNIT TEST CANNOT. unit/stop.sh pins enumeration and liveness against a fixture tree
# of ordinary files; no entry there is a process and no process is signalled. The property this helper exists for --
# a stop that is reported as done HAS happened, including everything the session spawned -- is a kernel property,
# and the three ways a child escapes a process-tree walk (a plain fork, setsid(2), and the double fork that re-parents
# the child away from the session) can only be demonstrated by running them.
#
# WHY A FIXTURE CGROUP AND NOT A LIVE SESSION. The helper walks one subtree, named by two globals. Pointing those
# at a cgroup this test creates and owns gives the real mechanism -- cgroup.procs, cgroup.kill, /proc verification --
# over processes this test spawned and reaps, with no dependency on a session running, no operator's allowlist read,
# and no way for a defect here to reach the sandbox account's own slice. The one form that must run against the real
# slice is `--all`, which by construction ends every session on the host including the one running the suite: it is
# proven by hand from a plain root shell, and lives in tests/manual/verify-live-flows.sh.
#
# The helper is SOURCED (inert by construction, see its entry point) so the fixture globals can be set.
# Only unit_working_directory is stubbed: the fixture cgroups are not systemd units, and attribution is best-effort
# and never decides liveness.
#
# Needs root (writing cgroup.procs and cgroup.kill) and a cgroup v2 hierarchy; skips without them.
#
# run.sh: serial
#
# Serial under `run.sh -j`: it makes a fixture cgroup at the cgroup root and signals real processes in it.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

section "session stop: the kill path against real processes (integration)"

readonly STOP_HELPER="/usr/local/libexec/ai-tools/ai-tools-stop"
if [[ ! -r "${STOP_HELPER}" ]]; then
    skip "session stop" "ai-tools-stop is not installed -- run: sudo ai-tools-admin system post-upgrade"
    finish; exit
fi

# The v2 mount, read the way the helper reads it: from /proc/mounts, never assumed.
CGROUP2_ROOT=""
while read -r _ mount_point fstype _; do
    [[ "${fstype}" == "cgroup2" ]] && { CGROUP2_ROOT="${mount_point}"; break; }
done < /proc/mounts
if [[ -z "${CGROUP2_ROOT}" || ! -d "${CGROUP2_ROOT}" ]]; then
    skip "session stop" "no cgroup v2 hierarchy on this host"
    finish; exit
fi

mktestdir
# Named by the harness's fixture rule, so the pre-run residue sweep recognises a slice an aborted run left at the cgroup
# root; stop_fixture_cleanup owns it during the run.
FIXTURE_SLICE="${CGROUP2_ROOT}/$(ai_test_name stop).slice"
# Where a process waits that joins the slice later. It is outside the slice the helper walks, and the teardown owns it
# the same way, so no process of this file is ended by a pid read earlier, which another process can hold by then.
FIXTURE_PARKING="${CGROUP2_ROOT}/$(ai_test_name parking).slice"
GO="${TESTDIR}/release-the-payloads"

# Teardown owns the fixture unconditionally: a payload that ignores SIGTERM, a run that aborts mid-assertion,
# and a helper defect all leave processes running, and every one of them is inside the fixture cgroup. cgroup.kill takes
# the whole subtree in one write; rmdir then succeeds once the kernel has reaped. Registered before the first cgroup is
# created.
stop_fixture_cleanup() {
    local dir root
    local _attempt
    for root in "${FIXTURE_SLICE}" "${FIXTURE_PARKING}"; do
        [[ -d "${root}" ]] || continue
        while IFS= read -r dir; do
            [[ -e "${dir}/cgroup.kill" ]] && printf '1' > "${dir}/cgroup.kill" 2>/dev/null
        done < <(find "${root}" -type d 2>/dev/null)
        for _attempt in 1 2 3 4 5 6 7 8 9 10; do
            find "${root}" -depth -type d -exec rmdir {} + 2>/dev/null
            [[ -d "${root}" ]] || break
            sleep 0.5
        done
    done
    return 0
}
on_teardown stop_fixture_cleanup

if ! mkdir -p "${FIXTURE_SLICE}/sess-a.service" "${FIXTURE_SLICE}/sess-b.service" \
              "${FIXTURE_SLICE}/sess-c.service" "${FIXTURE_PARKING}" 2>/dev/null; then
    skip "session stop" "cannot create a cgroup under ${CGROUP2_ROOT}"
    finish; exit
fi
pass "a fixture cgroup subtree can be created and is owned by this test"

# shellcheck source=/dev/null
source "${STOP_HELPER}" 2>/dev/null || true
if ! declare -F end_session >/dev/null 2>&1; then
    fail "sourcing ${STOP_HELPER} defined nothing -- the helper is not inert on source"
    finish; exit
fi

# Aim the walk at the fixture. The manager-service special case is pointed at a name that does not exist, so no cgroup
# in the fixture is descended-into rather than emitted. There is no exemption to neutralize: the helper does not spare
# a cgroup.
# shellcheck disable=SC2034  # each of these is read by the sourced helper
SANDBOX_SLICE="${FIXTURE_SLICE}"
# shellcheck disable=SC2034
MANAGER_SERVICE="${FIXTURE_SLICE}/no-such-manager.service"
# shellcheck disable=SC2034
CALLER="${PROJECTS_USER}"
# The uid a run names the user manager by; the restore itself is stubbed.
# shellcheck disable=SC2034
SANDBOX_UID=4242
FORCE_KILL=false
mkdir -p "${TESTDIR}/project"
# A path of its own for each class, so a handback line for a unit that is not a session would show as that path.
unit_working_directory() {
    if session_is_agent "$1"; then printf '%s' "${TESTDIR}/project"; else printf '%s' "${TESTDIR}/plumbing"; fi
}

# start_payload <cgroup-dir> <release-file> <bash-body> -- start a process, place it in the cgroup, and publish its pid
# in PAYLOAD_PID. Each payload blocks until its release file appears, so it is moved into the fixture BEFORE it forks
# anything: a child inherits its parent's cgroup at fork, which is the whole mechanism under test, and a child forked
# before the move would inherit the suite's own cgroup.
#
# TWO THINGS HERE ARE LOAD-BEARING, and both are about file descriptors rather than about stopping:
#
#   The pid is published in a GLOBAL, never returned through `$(...)`. A command substitution reads
#   until its pipe reaches EOF, and a background process started inside it INHERITS that pipe -- so
#   `pid="$(start_payload …)"` does not return until the payload exits, which for a `sleep 300`
#   payload is a hung test run rather than a failed assertion.
#
#   The payload's own stdio goes to /dev/null for the same class of reason: it must hold no
#   descriptor this suite writes results on. `disown` then keeps bash from printing its own
#   "Killed" job notice when the helper does exactly what the test asked it to.
#
# The payload places itself, with its own pid, before it does anything else, so no pid read earlier is ever moved,
# and one the kernel refuses a place exits. It waits for its release file for a minute at most, so a test that ends
# early does not leave it behind. The release file must not exist yet: a payload released at once can move on to another
# cgroup before this function has seen it in the one it was given.
PAYLOAD_PID=""
start_payload() {
    local cgroup_directory="$1" release="$2" body="$3" listed
    if [[ -e "${release}" ]]; then fail "the release file ${release##*/} exists ahead of its payload"; finish || true; exit 1; fi
    bash -c "printf '%s\n' \"\$\$\" 2>/dev/null > '${cgroup_directory}/cgroup.procs' || exit 1
             for (( waited = 0; waited < 1200; waited++ )); do [[ -e '${release}' ]] && break; sleep 0.05; done
             [[ -e '${release}' ]] || exit 1
             ${body}" >/dev/null 2>&1 &
    PAYLOAD_PID=$!
    disown "${PAYLOAD_PID}" 2>/dev/null || true
    for _ in {1..50}; do
        listed="$(cat "${cgroup_directory}/cgroup.procs" 2>/dev/null)" || listed=""
        grep -qx "${PAYLOAD_PID}" <<< "${listed}" && return 0
        sleep 0.1
    done
    fail "a payload could not be placed in ${cgroup_directory##*/}"
    finish || true
    exit 1
}
# wait_for <file> -- wait up to 5 seconds for a payload to write <file>; fails where it did not.
wait_for() { local _; for _ in {1..50}; do [[ -e "$1" ]] && return 0; sleep 0.1; done; return 1; }

# process_parent <pid> -- PRINT the ppid from /proc/<pid>/stat. Read after the LAST ')', since comm may contain one;
# the fields there are `state ppid ...`.
process_parent() {
    local stat_line fields
    [[ -r "/proc/$1/stat" ]] || return 1
    stat_line="$(< "/proc/$1/stat")" || return 1
    read -ra fields <<< "${stat_line##*) }"
    (( ${#fields[@]} > 1 )) || return 1
    printf '%s' "${fields[1]}"
}

# live_count <cgroup> -- how many of the cgroup's tasks are still in /proc. The helper's own verification is
# cgroup-based; this asks the process table separately, so a "stopped" claim is checked against something other
# than the mechanism that made it.
live_count() {
    local pid count=0
    while read -r pid; do [[ -d "/proc/${pid}" ]] && count=$(( count + 1 )); done \
        < <(cgroup_pids "$1")
    printf '%s' "${count}"
}

# ── The payloads: every way a child escapes a process-tree walk ───────────────────────────────
# sess-a: a plain child, a setsid(2) child (leaves the process group), and a double-forked
#         grandchild (re-parented away from the session, so it drops out of the ppid graph). All
#         three stay in the cgroup, which is why the cgroup is what this helper enumerates.
#
# EVERY SPAWN IS BACKGROUNDED, including the setsid one. `setsid sleep 300` without `&` runs in the FOREGROUND for its
# full 300 seconds, so the payload never reaches the lines after it and the case the test is named for is never created
# -- a fixture that quietly tests less than it claims.
start_payload "${FIXTURE_SLICE}/sess-a.service" "${GO}" \
    'sleep 300 & setsid sleep 300 & bash -c "sleep 300 &"; sleep 300'
sess_a_leader="${PAYLOAD_PID}"
# sess-b: ignores SIGTERM, so the graceful pass cannot end it and the run must escalate.
start_payload "${FIXTURE_SLICE}/sess-b.service" "${GO}" \
    'trap "" TERM; while :; do sleep 1; done'
# sess-c: exits promptly on SIGTERM -- the payload --force must kill anyway.
start_payload "${FIXTURE_SLICE}/sess-c.service" "${GO}" 'sleep 300'
touch "${GO}"

# Give the payloads a moment to fork their children before anything is asserted about the set.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    (( $(live_count "${FIXTURE_SLICE}/sess-a.service") >= 4 )) && break
    sleep 0.5
done

mapfile -t a_tasks < <(cgroup_pids "${FIXTURE_SLICE}/sess-a.service")
if (( ${#a_tasks[@]} >= 4 )); then
    pass "a session's descendants are all in its cgroup (${#a_tasks[@]} tasks: fork, setsid, double fork)"
else
    fail "expected at least 4 tasks in sess-a, found ${#a_tasks[@]}: ${a_tasks[*]}"
fi

# The double-forked grandchild is the case a ppid walk cannot see. What makes it unreachable is not that its parent
# became PID 1 specifically -- an ancestor marked PR_SET_CHILD_SUBREAPER adopts it instead,
# and a `systemd --user session` is one -- but that its parent is OUTSIDE the cgroup. So that is what is asserted:
# a task in the cgroup, other than the leader, whose parent is not in the cgroup. A walk rooted at the session leader
# cannot reach it whichever process adopted it.
declare -A a_task_set=()
for task_pid in "${a_tasks[@]}"; do a_task_set["${task_pid}"]=1; done
reparented=false
for task_pid in "${a_tasks[@]}"; do
    [[ "${task_pid}" == "${sess_a_leader}" ]] && continue
    task_parent="$(process_parent "${task_pid}" || true)"
    [[ -n "${task_parent}" && -z "${a_task_set[${task_parent}]:-}" ]] && reparented=true
done
if ${reparented}; then
    pass "a re-parented (double-forked) descendant is still found -- a ppid walk would miss it"
else
    fail "no descendant was re-parented out of the session; the double-fork payload did not take effect"
fi

# ── The graceful pass ─────────────────────────────────────────────────────────────────────────
outcome="$(end_session "${FIXTURE_SLICE}/sess-a.service")"
if [[ "${outcome}" == "terminated" ]]; then
    pass "a session that honours SIGTERM is reported as terminated"
else
    fail "expected 'terminated' for sess-a, got '${outcome}'"
fi
if [[ "$(live_count "${FIXTURE_SLICE}/sess-a.service")" == "0" ]] \
        && ! cgroup_is_live "${FIXTURE_SLICE}/sess-a.service"; then
    pass "every task of the stopped session is gone from /proc, not merely from the cgroup"
else
    fail "sess-a still has live tasks after a reported stop"
fi

# ── The escalation ────────────────────────────────────────────────────────────────────────────
# A payload that ignores SIGTERM must cost the grace period and then be killed -- and the trail must say which pass
# ended it, because that is the most useful line in it after an incident.
outcome="$(end_session "${FIXTURE_SLICE}/sess-b.service")"
if [[ "${outcome}" == "killed" ]]; then
    pass "a session that ignores SIGTERM escalates to SIGKILL and is reported as killed"
else
    fail "expected 'killed' for the SIGTERM-ignoring session, got '${outcome}'"
fi
if [[ "$(live_count "${FIXTURE_SLICE}/sess-b.service")" == "0" ]]; then
    pass "SIGKILL is not refusable: the ignoring session is gone from /proc"
else
    fail "the SIGTERM-ignoring session survived"
fi

# ── `--force` ───────────────────────────────────────────────────────────────────────────────────
# `--force` must never report `terminated`: it skips the graceful pass entirely, so the trail cannot claim a process was
# given the chance to flush anything.
FORCE_KILL=true
outcome="$(end_session "${FIXTURE_SLICE}/sess-c.service")"
FORCE_KILL=false
if [[ "${outcome}" == "killed" ]]; then
    pass "--force reports killed, never terminated -- no grace period was given"
else
    fail "expected 'killed' under --force, got '${outcome}'"
fi
if [[ "$(live_count "${FIXTURE_SLICE}/sess-c.service")" == "0" ]]; then
    pass "--force ends the session outright"
else
    fail "--force left live tasks"
fi

# ── The whole command, end to end ─────────────────────────────────────────────────────────────
# main() against the fixture slice: selection, confirmation, the kill, the verification sweep, the exit status
# and the trail -- the same code path an operator runs, over processes this test owns. One unit is named as ai-tools-run
# names a session's, since only that class has a handback line; the other is plumbing.
SESSION_UNIT="${FIXTURE_SLICE}/${SANDBOX_USER}-fixture-4001.service"
mkdir -p "${SESSION_UNIT}" "${FIXTURE_SLICE}/sess-p.service"
GO_D="${TESTDIR}/release-the-payloads-2"
start_payload "${SESSION_UNIT}" "${GO_D}" 'sleep 300 & sleep 300'
d_pid="${PAYLOAD_PID}"
start_payload "${FIXTURE_SLICE}/sess-p.service" "${GO_D}" 'sleep 300'
touch "${GO_D}"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    (( $(live_count "${SESSION_UNIT}") >= 2 )) && break
    sleep 0.5
done

# THE MANAGER RESTORE IS STUBBED, and this is the one stub that matters here. main() ends by restarting
# user@<uid>.service, which on this host is the REAL sandbox account's user manager -- a fixture run must not restart,
# or fail to restart, a live service outside its own testdir. The stub records that it was called, so the wiring is
# still asserted; what it must not do is act.
#
# IT RECORDS INTO A FILE, NOT A VARIABLE, and that is not a style choice. run_main captures main() through `$(...)`,
# which runs it in a SUBSHELL: a variable the stub sets there is gone the moment the substitution closes, so a flag
# would read `false` however faithfully the stub ran -- an assertion that fails while the code is correct. The marker
# outlives the subshell because the filesystem does. (Same family as the `$(...)` foot-guns already documented in this
# file's
# start_payload.)
RESTORE_MARKER="${TESTDIR}/restore-user-manager-called"
restore_user_manager() { : > "${RESTORE_MARKER}"; return 0; }

# run_main <dry-run?> -- set the request the way the argument parser would and run main(), capturing its output
# and status. Always `--yes`: the confirmation is covered in unit/stop.sh, and a prompt here would block the suite
# on a terminal read.
# shellcheck disable=SC2034  # the request globals are read by the sourced helper's main()
run_main() {
    rm -f "${RESTORE_MARKER}"
    DRY_RUN="$1"; ASSUME_YES=true; FORCE_KILL=false
    set +e
    MAIN_OUTPUT="$(main 2>&1)"
    MAIN_STATUS=$?
    set -e
}

run_main true
if (( MAIN_STATUS == 0 )) && [[ -d "/proc/${d_pid}" ]] \
        && grep -qi 'dry run' <<< "${MAIN_OUTPUT}"; then
    pass "a dry run reports the session and changes nothing (exit 0, the session still runs)"
else
    fail "dry run: status ${MAIN_STATUS}, leader alive=$([[ -d "/proc/${d_pid}" ]] && echo yes || echo no)"
fi

run_main false
if (( MAIN_STATUS == 0 )); then
    pass "the stop completes and reports success (exit 0)"
else
    fail "stop: expected exit 0, got ${MAIN_STATUS}: ${MAIN_OUTPUT}"
fi
if [[ ! -d "/proc/${d_pid}" ]] && [[ "$(live_count "${SESSION_UNIT}")" == "0" ]]; then
    pass "the reported success is true: the session and its children are gone from /proc"
else
    fail "a success was reported while tasks remained"
fi
if [[ "$(grep -F 'atr projects handback' <<< "${MAIN_OUTPUT}")" == "      atr projects handback ${TESTDIR}/project" ]]; then
    pass "the run prints the handback command for the session's project, and none for the unit that is not a session"
else
    fail "no reclaim guidance for the stopped project: ${MAIN_OUTPUT}"
fi
# The manager restore is part of the command, not an optional extra: the sweep covers every cgroup, so a run that kills
# without restoring leaves the host unable to start the next session.
if [[ -e "${RESTORE_MARKER}" ]]; then
    pass "the run restores the user manager it necessarily terminated"
else
    fail "main() completed without restoring the user manager"
fi

stop_log="${AI_TOOLS_LOG_DIR}/stop.log"
if grep -q "stopped session" "${stop_log}" 2>/dev/null \
        && grep -q "verified empty" "${stop_log}" 2>/dev/null; then
    pass "the trail records each session ended and that the result was verified"
else
    fail "the trail does not record the stop: $(tail -5 "${stop_log}" 2>&1)"
fi

# Nothing running is a successful stop, not an error -- the idempotence an operator relies on when re-running
# the command after an interrupted one. It brings the user manager back as a stop that ended sessions does,
# so the second run repairs a host whose manager did not come back after the first.
run_main false
if (( MAIN_STATUS == 0 )) && [[ -e "${RESTORE_MARKER}" ]]; then
    pass "re-running the stop with nothing left is exit 0 and restores the user manager"
else
    fail "second run: expected exit 0 and a restore, got ${MAIN_STATUS}: ${MAIN_OUTPUT}"
fi

# ── A process that joins the slice after round 1 ──────────────────────────────────────────────
# A session launched while the stop runs is met by a later read, not by the selection. The window is held rather
# than raced: the live reading is wrapped, and its second call, the read after round 1, first moves a process this test
# parked outside the slice into a cgroup of it. The process ignores SIGTERM, so a grace period would show as time
# and as a line of its own.
mkdir -p "${FIXTURE_SLICE}/sess-e.service" "${FIXTURE_SLICE}/sess-late.service"
GO_E="${TESTDIR}/release-the-payloads-3"
start_payload "${FIXTURE_SLICE}/sess-e.service" "${GO_E}" 'sleep 300'
# The parked process joins the slice itself when the test asks for it, and says whether the kernel let it.
JOIN="${TESTDIR}/join-the-slice"
start_payload "${FIXTURE_PARKING}" "${JOIN}" "trap '' TERM
    if printf '%s\n' \"\$\$\" 2>/dev/null > '${FIXTURE_SLICE}/sess-late.service/cgroup.procs'; then touch '${JOIN}.joined'
    else touch '${JOIN}.refused'; fi
    for (( i = 0; i < 300; i++ )); do sleep 1; done"
late_pid="${PAYLOAD_PID}"
touch "${GO_E}"
READ_CALLS="${TESTDIR}/live-reads"; : > "${READ_CALLS}"
eval "helper_read_live_cgroups() $(declare -f _ai_tools_stop__read_live_cgroups | tail -n +2)"
_ai_tools_stop__read_live_cgroups() {
    printf 'read\n' >> "${READ_CALLS}"
    if [[ "$(grep -c read "${READ_CALLS}")" == 2 ]]; then
        touch "${JOIN}"
        if wait_for "${JOIN}.joined"; then printf 'joined\n' >> "${READ_CALLS}"; fi
    fi
    helper_read_live_cgroups
}
run_main false
eval "_ai_tools_stop__read_live_cgroups() $(declare -f helper_read_live_cgroups | tail -n +2)"
if [[ -e "${JOIN}.refused" ]]; then
    skip "a process that joins the slice after round 1" "not exercised: the kernel refused the move into the fixture"
elif ! grep -q joined "${READ_CALLS}"; then
    fail "the slice was not read again after round 1: $(tr '\n' ' ' < "${READ_CALLS}"), output: ${MAIN_OUTPUT}"
elif (( MAIN_STATUS == 0 )) && [[ "$(live_count "${FIXTURE_SLICE}/sess-late.service")" == 0 && ! -d "/proc/${late_pid}" ]] \
        && grep -qE '^  KILLED     sess-late\.service .*\(round 2, no grace period\)' <<< "${MAIN_OUTPUT}"; then
    pass "a process that joins the slice after round 1 is ended by round 2, and the run exits 0"
else
    fail "a process that joined after round 1: status ${MAIN_STATUS}, alive=$([[ -d "/proc/${late_pid}" ]] && echo yes || echo no): ${MAIN_OUTPUT}"
fi

# ── A threaded subtree, as the kernel reads it ────────────────────────────────────────────────
# A process can hold a thread in a threaded child of its cgroup, where cgroup.procs does not read and cgroup.kill is
# refused. The domain cgroup over it lists the process and takes the kill for the subtree, so the unit ends as any other
# does. This is a check of that kernel reading and not of a change to the helper: the fixture proves its own state
# first, and a host that does not build one is reported as not exercised.
threaded_unit="${FIXTURE_SLICE}/sess-t.service"
mkdir -p "${threaded_unit}/workers"
threaded_state="the kernel did not make the child threaded"
if printf 'threaded' 2>/dev/null > "${threaded_unit}/workers/cgroup.type"; then
    # Each thread places itself: the process in the domain cgroup, then its second thread in the threaded child.
    printf '%s\n' 'import os, sys, threading, time' 'unit, ready = sys.argv[1:]' 'def work():' \
        '    open(unit + "/workers/cgroup.threads", "w").write(str(threading.get_native_id()))' \
        '    open(ready, "w").write(str(threading.get_native_id()))' '    time.sleep(300)' \
        'open(unit + "/cgroup.procs", "w").write(str(os.getpid()))' \
        'threading.Thread(target=work, daemon=True).start()' 'time.sleep(300)' > "${TESTDIR}/threads.py"
    start_payload "${FIXTURE_PARKING}" "${TESTDIR}/release-the-threads" \
        "exec /usr/bin/python3 -I '${TESTDIR}/threads.py' '${threaded_unit}' '${TESTDIR}/thread-ready'"
    threaded_pid="${PAYLOAD_PID}"
    touch "${TESTDIR}/release-the-threads"
    threaded_state="the kernel refused the process or its thread a place in the threaded subtree"
    if wait_for "${TESTDIR}/thread-ready"; then
        moved_thread=""; read -r moved_thread 2>/dev/null < "${threaded_unit}/workers/cgroup.threads" || true
        listed_process=""; read -r listed_process 2>/dev/null < "${threaded_unit}/workers/cgroup.procs" || true
        [[ -n "${moved_thread}" && "${moved_thread}" == "$(cat "${TESTDIR}/thread-ready")" && -z "${listed_process}" ]] \
            && threaded_state=""
    fi
fi
if [[ -n "${threaded_state}" ]]; then
    skip "a threaded subtree" "not exercised: ${threaded_state}"
else
    pass "the fixture holds a thread in a threaded child whose cgroup.procs does not read (control)"
    run_main false
    if (( MAIN_STATUS == 0 )) && [[ ! -d "/proc/${threaded_pid}" ]] \
            && ! grep -qE 'STILL UP|^MSG-F9U5$' <<< "${MAIN_OUTPUT}"; then
        pass "a unit with a thread in a threaded child is ended through its domain cgroup, exit 0"
    else
        fail "a threaded subtree: status ${MAIN_STATUS}, alive=$([[ -d "/proc/${threaded_pid}" ]] && echo yes || echo no): ${MAIN_OUTPUT}"
    fi
fi

# ── The mechanism the guarantee prefers ───────────────────────────────────────────────────────
# cgroup.kill (5.14+) is what makes the kill atomic against a fork. Its absence is a supported fallback, so this asserts
# which one this host actually used rather than requiring either.
if [[ -e "${SESSION_UNIT}/cgroup.kill" ]]; then
    if grep -q "no cgroup.kill on this kernel" "${stop_log}" 2>/dev/null; then
        fail "cgroup.kill exists on this host but the run reported it absent"
    else
        pass "the atomic cgroup.kill path is available and was not reported as absent"
    fi
else
    skip "cgroup.kill" "kernel predates 5.14; the per-pid fallback carried the run"
fi

finish
