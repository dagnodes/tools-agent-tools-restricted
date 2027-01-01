#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/chown.sh
# Hermetic unit tests for the deployed ai-tools-chown helper: it acts only on agent (SANDBOX_USER)-owned paths, hands
# ordinary ones back to <projects-user>:SANDBOX_GROUP with world bits stripped, quarantines secret-named ones
# to <projects-user>:<projects-user> 600, honors '!' exclusions, refuses paths outside the allowlist, and is TOCTOU-safe
# (pinned fd, refuses symlink redirection, takes the owner and mode from the pinned inode, also under a live
# `renameat2(RENAME_EXCHANGE)` race), and keeps a directory's mask where raising it would give another account's ACL
# entry a permission. Installed helper against a /tmp testdir with a dummy allowlist. This test stays out of /var/log
# to keep its hermetic boundary; the audit-log FILE's ownership and mode are pinned in perms.sh (the written log line
# itself is not asserted).

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-chown"
section "ai-tools-chown: handback + secret quarantine + guards (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-chown" "not installed at ${HELPER}"; finish; exit
fi

mktestdir
proj="${TESTDIR}/proj"; excl="${proj}/vendor"
mkdir -p "${proj}" "${excl}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}" "${excl}"   # pre-existing project dirs
chmod 0755 "${TESTDIR}" "${proj}" "${excl}"                       # traversable for the EACCES check
mk_allowlist "@ ${proj}" "! ${excl}"
# The shipped secret set classifies every case: the loader's file hook names a path that does not exist, so no case
# reads the projects user's own secret-patterns. A case that drives a file of its own sets the hook for that run.
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-secret-patterns"

# Run the validator the way the hook does: detached from any tty, stdin from /dev/null, so it takes its non-interactive
# apply branch. Captures stderr for the NOTICE assertions.
run() { setsid "${HELPER}" "$1" < /dev/null > /dev/null 2>"${2:-/dev/null}" || true; }

# (1) A path outside the allowlist is left untouched. The reactive hook handler runs per written file,
# so an out-of-allowlist path is a graceful skip (exit 0, no hand-back) rather than a hard error: the file stays
# SANDBOX_USER-owned, never chowned to the operator.
out="${TESTDIR}/outside"; : > "${out}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${out}"; chmod 644 "${out}"
"${HELPER}" "${out}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%U:%G' "${out}")" == "${SANDBOX_USER}:${SANDBOX_GROUP}" ]]; then
    pass "leaves an out-of-allowlist path untouched (no hand-back)"
else
    fail "acted on an out-of-allowlist path: now $(stat -c '%U:%G' "${out}")"
fi

# (2) Ordinary agent-written file -> projects-user:SANDBOX_GROUP, world bits stripped.
ord="${proj}/note.txt"; : > "${ord}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${ord}"; chmod 0644 "${ord}"
run "${ord}"
if [[ "$(stat -c '%U:%G' "${ord}")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" && "$(perm "${ord}")" == 640 ]]; then
    pass "ordinary agent file -> ${PROJECTS_USER}:${SANDBOX_GROUP} 640 (644 -> 640)"
else
    fail "ordinary file ended $(stat -c '%U:%G' "${ord}") $(perm "${ord}")"
fi

# (2a) A data file the Write tool stamped group-executable (0670, no ACL) -> the stray group execute is stripped while
# group write is kept (owner has no execute, so it is not a script).
gx="${proj}/data.bin"; : > "${gx}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${gx}"; chmod 0670 "${gx}"
run "${gx}"
if [[ "$(perm "${gx}")" == 660 ]]; then
    pass "data file with stray group execute -> 660 (670 -> 660, execute stripped, write kept)"
else
    fail "stray-exec data file ended $(perm "${gx}") (want 660)"
fi

# (2b) A genuine script the agent wrote (owner rwx) keeps its group r-x -- owner-execute marks it executable,
# so handback strips only world and leaves 750.
scr="${proj}/run.sh"; : > "${scr}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${scr}"; chmod 0755 "${scr}"
run "${scr}"
if [[ "$(perm "${scr}")" == 750 ]]; then
    pass "agent script -> 750 (755 -> 750, group r-x kept)"
else
    fail "script ended $(perm "${scr}") (want 750)"
fi

# (2c) On an ACL'd file the strip targets the MASK only: an agent data file whose mask is rwx (the mask-execute
# that surfaces as `-rw-rwx---+`) drops to mask rw, so the operator group keeps read+WRITE and the agent can still edit
# it next turn -- only execute is removed.
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    am="${proj}/acl.txt"; : > "${am}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${am}"; chmod 0660 "${am}"
    setfacl -m "g:${SANDBOX_GROUP}:rwx" "${am}"                 # forces mask rwx (shows -rw-rwx---+)
    run "${am}"
    am_mask="$(getfacl -pc "${am}" 2>/dev/null | grep '^mask::' || true)"
    if [[ "${am_mask}" == "mask::rw-" ]]; then
        pass "ACL'd data file: mask rwx -> rw (execute stripped, write preserved)"
    else
        fail "ACL'd file mask ended '${am_mask}' (want mask::rw-)"
    fi
else
    skip "ai-tools-chown ACL mask case" "setfacl/getfacl not available"
fi

# (3) Secret-named agent files are quarantined to the projects user's PRIVATE group, 600,
#     with a NOTICE; representative names incl. an upper-case match.
sec_ok=true
for name in .env.local id_ed25519 server.key cert.pem .pgpass ID_ED25519; do
    s="${proj}/${name}"; : > "${s}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${s}"; chmod 0644 "${s}"
    err="${TESTDIR}/err"; run "${s}" "${err}"
    if [[ "$(stat -c '%U:%G' "${s}")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${s}")" == 600 ]] \
            && grep -qi 'notice' "${err}"; then
        :
    else
        sec_ok=false
        fail "secret ${name}: $(stat -c '%U:%G' "${s}") $(perm "${s}") (want ${PROJECTS_USER}:${PROJECTS_GROUP} 600 + NOTICE)"
    fi
done
${sec_ok} && pass "secret-named files -> ${PROJECTS_USER}:${PROJECTS_GROUP} 600 + NOTICE (incl. upper-case)"
# The NOTICE's identity, asserted by code on the last run's output: the wording above is content (that a breach was
# reported at all), the code is which situation reported it.
assert_msg MSG-A6D8 "$(cat "${err}")" "the breach NOTICE carries its message code"

# (3b) The seal is 600 whatever mode the session wrote (secret-handling.rule.md): one mode loses owner execute, one
# gains owner write, and the NOTICE names the mode each ends at. Each file carries the sandbox group's entry a claimed
# tree gives it, which the seal masks and the strip removes.
for sealed_from in 0755 0400; do
    s="${proj}/.env.from-${sealed_from}"; : > "${s}"
    chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${s}"
    sealed_acl=false
    if setfacl -m "g:${SANDBOX_GROUP}:rw" "${s}" 2>/dev/null \
            && grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${s}" 2>/dev/null)"; then
        sealed_acl=true
    fi
    chmod "${sealed_from}" "${s}"
    err="${TESTDIR}/err-${sealed_from}"; run "${s}" "${err}"
    if ! ${sealed_acl}; then
        skip "the sandbox group entry on a sealed secret" "setfacl did not plant the entry"
    elif grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${s}" 2>/dev/null)"; then
        fail "a secret-named file written ${sealed_from} keeps the sandbox group's ACL entry after the seal"
    else
        pass "a secret-named file written ${sealed_from} loses the sandbox group's ACL entry with the seal"
    fi
    if [[ "$(stat -c '%U:%G %a' "${s}")" == "${PROJECTS_USER}:${PROJECTS_GROUP} 600" ]] \
            && grep -qF "mode ${sealed_from#0} -> 600" "${err}"; then
        pass "a secret-named file written ${sealed_from} is sealed 600, and the NOTICE says so"
    else
        fail "a secret-named file written ${sealed_from}: $(stat -c '%U:%G %a' "${s}"), NOTICE: $(_san "$(cat "${err}")")"
    fi
done

# (3c) A secret-named directory the session created is handed back shared (secret-handling.rule.md), and the files in it
# by their own names: the secret-named one sealed, the other shared.
sd="${proj}/.env.d"; mkdir "${sd}"; : > "${sd}/.env.local"; : > "${sd}/notes.txt"
chown -R "${SANDBOX_USER}:${SANDBOX_GROUP}" "${sd}"; chmod 0755 "${sd}"; chmod 0644 "${sd}/.env.local" "${sd}/notes.txt"
run "${sd}/.env.local"; run "${sd}/notes.txt"; run "${sd}"
sd_state="$(stat -c '%U:%G %a' "${sd}")|$(stat -c '%U:%G %a' "${sd}/.env.local")|$(stat -c '%U:%G %a' "${sd}/notes.txt")"
sd_want="${PROJECTS_USER}:${SANDBOX_GROUP} 770|${PROJECTS_USER}:${PROJECTS_GROUP} 600|${PROJECTS_USER}:${SANDBOX_GROUP} 640"
if [[ "${sd_state}" == "${sd_want}" ]]; then
    pass "a secret-named directory is handed back shared, its secret-named file sealed and its other file shared"
else
    fail "the secret-named directory: ${sd_state} (want ${sd_want})"
fi

# (4) The agent cannot read a quarantined secret -- asserted against the deployed file rather than inferred from its
# mode.
qs="${proj}/.env.local"
if ! sudo -u "${SANDBOX_USER}" cat "${qs}" < /dev/null > /dev/null 2>&1; then
    pass "the agent cannot read the quarantined secret (EACCES)"
else
    fail "the agent could still read ${qs} after quarantine"
fi

# (5) A user-owned secret (not agent-written) is left untouched -- no false breach.
us="${proj}/.npmrc"; : > "${us}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${us}"; chmod 0640 "${us}"
err="${TESTDIR}/err2"; run "${us}" "${err}"
if [[ "$(stat -c '%U:%G' "${us}")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${us}")" == 640 ]] \
        && ! grep -qi 'notice' "${err}" && ! grep -qxF -- MSG-A6D8 "${err}"; then
    pass "a user-owned secret is left untouched (no false breach NOTICE)"
else
    fail "user-owned secret altered: $(stat -c '%U:%G' "${us}") $(perm "${us}")"
fi

# (6) '!'-excluded subtree: an agent file there keeps its ownership.
ex="${excl}/build.out"; : > "${ex}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${ex}"
run "${ex}"
if [[ "$(stat -c '%U:%G' "${ex}")" == "${SANDBOX_USER}:${SANDBOX_GROUP}" ]]; then
    pass "'!'-excluded subtree: ownership preserved"
else
    fail "excluded file was handed back: $(stat -c '%U:%G' "${ex}")"
fi

# (7) A directory the agent created -> projects-user:SANDBOX_GROUP, world stripped, group rwx kept.
dp="${proj}/made"; mkdir "${dp}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${dp}"; chmod 0755 "${dp}"
run "${dp}"
if [[ "$(stat -c '%U:%G' "${dp}")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" && "$(perm "${dp}")" == 770 ]]; then
    pass "agent-created dir -> ${PROJECTS_USER}:${SANDBOX_GROUP} 770 (755 -> 770)"
else
    fail "dir ended $(stat -c '%U:%G' "${dp}") $(perm "${dp}")"
fi

# (8) A user-owned dir (not agent-created) is left untouched (dir-owner guard).
ud="${proj}/userdir"; mkdir "${ud}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ud}"; chmod 0700 "${ud}"
run "${ud}"
if [[ "$(stat -c '%U:%G' "${ud}")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${ud}")" == 700 ]]; then
    pass "a user-owned dir is left untouched (dir-owner guard)"
else
    fail "user-owned dir modified: $(stat -c '%U:%G' "${ud}") $(perm "${ud}")"
fi

# (9) A hardlinked file (nlink>1) is left untouched.
hp="${proj}/hard"; : > "${hp}"; ln "${hp}" "${proj}/hardlink"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${hp}"
run "${hp}"
if [[ "$(stat -c '%U:%G' "${hp}")" == "${SANDBOX_USER}:${SANDBOX_GROUP}" ]]; then
    pass "a hardlinked file (nlink>1) is left untouched"
else
    fail "hardlinked file was handed back: $(stat -c '%U:%G' "${hp}")"
fi

# (10) Symlink redirection out of the tree is refused; the outside victim is untouched.
victim="${TESTDIR}/victim"; : > "${victim}"; chown root:root "${victim}"; chmod 0600 "${victim}"
vbefore="$(stat -c '%U:%G %a' "${victim}")"
sl="${proj}/link"; ln -s "${victim}" "${sl}"
run "${sl}"
if [[ "$(stat -c '%U:%G %a' "${victim}")" == "${vbefore}" && -L "${sl}" ]]; then
    pass "symlink to an outside victim is refused; victim untouched (${vbefore})"
else
    fail "symlink redirection modified the outside victim: now $(stat -c '%U:%G %a' "${victim}")"
fi

# (11) Argument handling: `--yes` (the batch caller's per-path-prompt skip) is accepted and applies the same hand-back;
# an unknown option or a second path is rejected (usage, rc 2).
by="${proj}/batch.txt"; : > "${by}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${by}"; chmod 0644 "${by}"
setsid "${HELPER}" --yes "${by}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%U:%G' "${by}")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" ]]; then
    pass "--yes applies the hand-back (batch mode)"
else
    fail "--yes run left ${by} at $(stat -c '%U:%G' "${by}")"
fi
badopt_rc=0; "${HELPER}" --frob "${by}" < /dev/null > /dev/null 2>&1 || badopt_rc=$?
twoarg_rc=0; "${HELPER}" "${by}" "${by}" < /dev/null > /dev/null 2>&1 || twoarg_rc=$?
if [[ "${badopt_rc}" == 2 && "${twoarg_rc}" == 2 ]]; then
    pass "unknown option and extra path are usage errors (rc 2)"
else
    fail "argument validation wrong (unknown-opt rc=${badopt_rc}, two-path rc=${twoarg_rc})"
fi

# (12) Symlinked PARENT: a link INSIDE the project pointing at an outside directory cannot smuggle an out-of-allowlist
# file into handback. `realpath -e` canonicalises the whole path (parents included), so a hand-back of proj/evildir/loot
# -- where evildir -> an outside dir -- resolves to the real outside path, which is not under any allowlisted project
# and is left untouched. Distinct from (10), which redirects the FINAL component.
outdir="${TESTDIR}/outside_dir"; mkdir -p "${outdir}"
loot="${outdir}/loot"; : > "${loot}"; chown root:root "${loot}"; chmod 0600 "${loot}"
lbefore="$(stat -c '%U:%G %a' "${loot}")"
ln -s "${outdir}" "${proj}/evildir"           # symlinked parent inside the project
run "${proj}/evildir/loot"
if [[ "$(stat -c '%U:%G %a' "${loot}")" == "${lbefore}" ]]; then
    pass "symlinked parent cannot smuggle an out-of-allowlist file into handback (loot untouched)"
else
    fail "symlinked parent redirected handback onto an outside file: now $(stat -c '%U:%G %a' "${loot}")"
fi

# (13) The owner the apply acts on is the pinned inode's, not the path string's. The helper reads owner and mode
# through the path before it pins the inode, and a rename exchange can answer those reads from a decoy. The interactive
# prompt sits between the reads and the pin, so a pty pauses the helper there and the test makes the inode
# operator-owned before answering yes: the apply must refuse. The control run answers yes without the change and must
# hand back, which proves the prompt route reached the apply. pty_apply <path> <change-owner-to-or-empty>: run
# the helper on a pty, wait for its prompt, optionally chown the path, answer yes. Prints "prompted" once the prompt was
# seen.
pty_apply() {
    python3 -I - "${HELPER}" "$1" "${2-}" <<'PY'
import os, pty, select, sys, time
helper, path, new_owner = sys.argv[1], sys.argv[2], sys.argv[3]
pid, fd = pty.fork()
if pid == 0:
    os.execv(helper, [helper, path])
seen, deadline = b"", time.monotonic() + 15
while b"Apply?" not in seen and time.monotonic() < deadline:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            seen += os.read(fd, 4096)
        except OSError:
            break
if b"Apply?" in seen:
    print("prompted")
    if new_owner:
        user, group = new_owner.split(":")
        import grp, pwd
        os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    os.write(fd, b"y\n")
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    if os.waitpid(pid, os.WNOHANG)[0]:
        break
    try:
        if select.select([fd], [], [], 0.5)[0]:
            os.read(fd, 4096)
    except OSError:
        pass
else:
    os.kill(pid, 9)
PY
}
if command -v python3 >/dev/null 2>&1; then
    ctl="${proj}/pinned-control.txt"; : > "${ctl}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${ctl}"; chmod 0644 "${ctl}"
    ctl_seen="$(pty_apply "${ctl}" "")"
    swp="${proj}/pinned-swap.txt"; : > "${swp}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${swp}"; chmod 0644 "${swp}"
    swp_seen="$(pty_apply "${swp}" "${PROJECTS_USER}:${PROJECTS_GROUP}")"
    if [[ "${ctl_seen}" != prompted || "${swp_seen}" != prompted ]]; then
        fail "pinned-owner check: the helper did not prompt on a pty (control '${ctl_seen}', swap '${swp_seen}')"
    elif [[ "$(stat -c '%U:%G %a' "${ctl}")" != "${PROJECTS_USER}:${SANDBOX_GROUP} 640" ]]; then
        fail "pinned-owner control: a confirmed apply left $(stat -c '%U:%G %a' "${ctl}") (want ${PROJECTS_USER}:${SANDBOX_GROUP} 640)"
    elif [[ "$(stat -c '%U:%G %a' "${swp}")" == "${PROJECTS_USER}:${PROJECTS_GROUP} 644" ]]; then
        pass "an inode no longer agent-owned at the pin is refused (owner and mode read from the descriptor)"
    else
        fail "the apply acted on an inode the pin found operator-owned: now $(stat -c '%U:%G %a' "${swp}")"
    fi
else
    skip "pinned-owner check" "python3 not installed"
fi

# (14) The same check under a live rename exchange. The helper reads the identity, then the owner and mode,
# through separate path lookups, and a racer swapping the path with a decoy can answer them from different inodes
# before the pin. The decoy is an operator-owned 755 file, so a run that pinned it on the agent file's owner read would
# hand the operator's file to the agent group, and a run that pinned the agent's 674 file on the decoy's mode read would
# leave it 670 (the script plan) where its own reads give 660. Neither outcome may occur in any run. The window is a few
# lookups wide, so this is a stress check that catches a regression with some probability per run; case (13) is
# the deterministic one. The first 150 runs race without pause, the most pressure on the window; against that racer
# a host may refuse every run, which is correct. The runs after them each swap out and back once, at a random moment
# in the first 100 ms, so the path is stable for most of each run: one of them handing the agent file back is required,
# which proves the apply is reachable from this fixture, and every run is held to never acting on a mixed
# read.
# race_exchange <a> <b> <flood|blip>: swap <a> and <b> with renameat2(RENAME_EXCHANGE) until killed (`flood`), or swap
# them out and back once after a random 0..100 ms and then wait to be killed (`blip`). `exec` makes the background job's
# pid the racer's own, so the kill stops it; a racer left running would swap the next run's fixture during setup.
race_exchange() {
    exec python3 -I - "$1" "$2" "$3" <<'PY'
import ctypes, os, random, sys, time
libc = ctypes.CDLL(None, use_errno=True)
a, b = (os.fsencode(p) for p in sys.argv[1:3])
def exchange():
    if libc.renameat2(-100, a, -100, b, 2) != 0:
        sys.exit("renameat2: " + os.strerror(ctypes.get_errno()))
if sys.argv[3] == "blip":
    time.sleep(random.random() / 10)
    exchange()
    exchange()
    time.sleep(3600)
while True:
    exchange()
PY
}
if command -v python3 >/dev/null 2>&1; then
    rp="${proj}/race.txt"; rq="${proj}/race-decoy.txt"
    flood_runs=150 runs=170 handed=0 left=0 racer_errors=0 mixed=""
    for (( n = 0; n < runs; n++ )); do
        rm -f "${rp}" "${rq}"
        : > "${rp}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${rp}"; chmod 0674 "${rp}"
        : > "${rq}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${rq}"; chmod 0755 "${rq}"
        agent_ino="$(stat -c %i "${rp}")"
        racer_mode=flood; (( n < flood_runs )) || racer_mode=blip
        race_exchange "${rp}" "${rq}" "${racer_mode}" 2>"${TESTDIR}/racer.err" &
        racer=$!
        run "${rp}"
        kill "${racer}" 2>/dev/null || true
        wait "${racer}" 2>/dev/null || true
        if kill -0 "${racer}" 2>/dev/null; then
            fail "rename-exchange race: the racer outlived its kill in run ${n}, so later runs would not be read"
            break
        fi
        [[ -s "${TESTDIR}/racer.err" ]] && racer_errors=$(( racer_errors + 1 ))
        # The racer stopped at an arbitrary point, so a name may hold either inode: each is identified by its number,
        # read with its owner and mode in one stat.
        for f in "${rp}" "${rq}"; do
            read -r ino state_owner state_mode < <(stat -c '%i %U:%G %a' "${f}")
            state="${state_owner} ${state_mode}"
            if [[ "${ino}" == "${agent_ino}" ]]; then
                case "${state}" in
                    "${SANDBOX_USER}:${SANDBOX_GROUP} 674") left=$(( left + 1 )) ;;
                    "${PROJECTS_USER}:${SANDBOX_GROUP} 660") handed=$(( handed + 1 )) ;;
                    *) mixed+="run ${n}: agent file ${state}; " ;;
                esac
            elif [[ "${state}" != "${PROJECTS_USER}:${PROJECTS_GROUP} 755" ]]; then
                mixed+="run ${n}: operator decoy ${state}; "
            fi
        done
    done
    rm -f "${rp}" "${rq}"
    if (( racer_errors > 0 )); then
        fail "rename-exchange race: the racer failed in ${racer_errors} run(s): $(head -n1 "${TESTDIR}/racer.err")"
    elif [[ -n "${mixed}" ]]; then
        fail "rename-exchange race: an apply mixed two inodes -- ${mixed}"
    elif (( handed == 0 )); then
        fail "rename-exchange race: no run handed the agent file back in ${runs}, so the apply was never reached"
    else
        pass "rename-exchange race: ${runs} runs, ${handed} handed back, ${left} refused, none acted on a mixed read"
    fi
else
    skip "rename-exchange race" "python3 not installed"
fi

# A present secret-patterns file the loader refuses to read refuses the handback (exit 1, under the library's code):
# the path stays sandbox-owned, where a classification on a set the operator did not write would hand it back. Driven
# through the loader's file hook at a directory, the one unreadable state root meets on any host; case (2) is
# the control, the same shape of path handed back when the file reads.
unread="${proj}/unread.txt"; : > "${unread}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${unread}"; chmod 0644 "${unread}"
mkdir -p "${TESTDIR}/patterns-dir"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir" setsid "${HELPER}" "${unread}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 1 )) && [[ "$(stat -c '%U:%G' "${unread}")" == "${SANDBOX_USER}:${SANDBOX_GROUP}" ]]; then
    pass "an unreadable secret-patterns file refuses the handback (exit 1) and leaves the path sandbox-owned"
else
    fail "an unreadable secret-patterns file: rc=${rc}, path is $(stat -c '%U:%G' "${unread}") (want 1, ${SANDBOX_USER}:${SANDBOX_GROUP})"
fi
assert_msg MSG-S4T9 "${err}" "the refusal names the unreadable file under the library's code"

# A '!' line in the operator's file exempts its path and what is under it: a secret-named file the agent wrote there is
# handed back shared, as any other file, with no NOTICE, while the same name outside the exemption is sealed in the same
# file's run, the control. A file the loader refuses for a '!' line refuses the handback before the first write,
# under the line's code, and the path stays sandbox-owned.
exempt_dir="${proj}/fixtures"; mkdir -p "${exempt_dir}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${exempt_dir}"; chmod 0755 "${exempt_dir}"
printf '.env*\n!%s\n' "${exempt_dir}" > "${TESTDIR}/patterns-exempt"
exempt_file="${exempt_dir}/.env.test"; sealed_file="${proj}/.env.exempt-control"
for f in "${exempt_file}" "${sealed_file}"; do
    : > "${f}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${f}"; chmod 0644 "${f}"
done
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" run "${sealed_file}" "${TESTDIR}/sealed-err"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" run "${exempt_file}" "${TESTDIR}/exempt-err"
if [[ "$(stat -c '%U:%G %a' "${sealed_file}")" != "${PROJECTS_USER}:${PROJECTS_GROUP} 600" ]]; then
    fail "the exemption's control: $(stat -c '%U:%G %a' "${sealed_file}") (want ${PROJECTS_USER}:${PROJECTS_GROUP} 600)"
elif [[ "$(stat -c '%U:%G %a' "${exempt_file}")" == "${PROJECTS_USER}:${SANDBOX_GROUP} 640" ]] \
        && ! grep -qxF MSG-A6D8 "${TESTDIR}/exempt-err"; then
    pass "a secret-named file under a '!' line is handed back shared with no NOTICE, beside a sealed control"
else
    fail "a secret-named file under a '!' line: $(stat -c '%U:%G %a' "${exempt_file}"), stderr: $(_san "$(cat "${TESTDIR}/exempt-err")")"
fi
printf '.env*\n!fixtures\n' > "${TESTDIR}/patterns-relative"
refused_file="${proj}/refused.txt"; : > "${refused_file}"
chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${refused_file}"; chmod 0644 "${refused_file}"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-relative" setsid "${HELPER}" "${refused_file}" < /dev/null 2>&1 >/dev/null)" \
    || rc=$?
if (( rc == 1 )) && [[ "$(stat -c '%U:%G' "${refused_file}")" == "${SANDBOX_USER}:${SANDBOX_GROUP}" ]]; then
    pass "a file refused for a relative '!' line refuses the handback (exit 1) and leaves the path sandbox-owned"
else
    fail "a relative '!' line: rc=${rc}, path is $(stat -c '%U:%G' "${refused_file}") (want 1, ${SANDBOX_USER}:${SANDBOX_GROUP})"
fi
assert_msg MSG-R2N8 "${err}" "the refusal names the '!' line under the library's code"

# A file and a directory the session made in /tmp and moved into the project keep ai_tools_tmp_t. The helper hands each
# back and does not change its type, which stays until a re-claim relabels it; the fixture at the type it was born
# with is the control. The helper runs here as unconfined root, so whether ai_tools_handback_t may open the type is
# integration/selinux.sh's assertion over the loaded policy, and this case is about what the helper writes.
moved_file="${proj}/moved.txt"; moved_dir="${proj}/moved-dir"; born="${proj}/born.txt"
: > "${moved_file}"; : > "${born}"; mkdir -p "${moved_dir}"
chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${moved_file}" "${moved_dir}" "${born}"
chmod 0660 "${moved_file}" "${born}"; chmod 0770 "${moved_dir}"
if chcon -t ai_tools_tmp_t "${moved_file}" "${moved_dir}" 2>/dev/null; then
    born_type="$(stat -c '%C' "${born}" | cut -d: -f3)"
    run "${moved_file}"; run "${moved_dir}"; run "${born}"
    for case in "${moved_file}:ai_tools_tmp_t" "${moved_dir}:ai_tools_tmp_t" "${born}:${born_type}"; do
        path="${case%:*}"; want="${case##*:}"
        got_owner="$(stat -c '%U' "${path}")"; got_type="$(stat -c '%C' "${path}" | cut -d: -f3)"
        if [[ "${got_owner}" == "${PROJECTS_USER}" && "${got_type}" == "${want}" ]]; then
            pass "${path##*/} (${want}) is handed back and keeps its SELinux type"
        else
            fail "${path##*/}: owner ${got_owner}, type ${got_type} (want ${PROJECTS_USER}, ${want})"
        fi
    done
else
    skip "a path moved in from /tmp" "chcon -t ai_tools_tmp_t failed: SELinux is disabled here or the ai_tools module is not loaded"
fi

# A refused open of the pin exits 4, so the daemon answers ERR and a sweep counts the path as not handed back. Root
# opens any regular file and a FIFO is refused earlier by type, so no fixture a root run arranges reaches that branch:
# the open line is read from the helper instead.
# shellcheck disable=SC2016  # the helper's source text, matched literally
open_line="$(grep -F '{ exec {fd}< "${canonical}"; } 2>/dev/null' "${HELPER}" || true)"
if [[ "${open_line}" == *'|| exit 4' && "${open_line}" != *'|| exit 0'* ]]; then
    pass "a refused open of the pin exits 4, not the silent-skip 0"
else
    fail "the pin's open line does not exit 4: '${open_line}'"
fi

# ── A directory whose ACL holds another account's entry the handback's mask would bring into effect ────────────────
# The handback reads a sandbox-owned directory's ACL against a proposed mask of rwx and keeps the mask where an entry
# would gain a bit: the owner and the group change as on every directory, the bits for other accounts go, the mask reads
# as before, and the path is reported under MSG-H4R4 with the mode it ended at. Each fixture's entry is read back masked
# before the run, so a fixture that did not take its entry cannot read as a kept mask. The same directory with the entry
# in effect is the control, handed back as today.
section "ai-tools-chown: a directory whose mask the handback keeps"
mask_of() { command grep -E '^mask::' <<<"$(getfacl -p -n -- "$1" 2>/dev/null)" | cut -d: -f3; }
entry_masked() { command grep -qE "^$2[[:space:]]+#effective:$3" <<<"$(getfacl -p -n -- "$1" 2>/dev/null)"; }
# kept_dir <name> <mode> [<acl>] : a sandbox-owned directory under the project at <mode>, holding <acl> where given.
kept_dir() {
    local d="${proj}/$1"
    mkdir "${d}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${d}"; chmod "$2" "${d}"
    [[ -z "${3:-}" ]] || setfacl -n -m "$3" "${d}"
}
# The 755 directory starts in the projects user's group, a group other than the one the handback gives it, so its row
# reads the regroup and the whole mode change, 755 -> 750, from the report; each run's exit status is read.
for kept_case in "kept-750 0750 750 750" "kept-550 0550 550 550" "kept-755 0755 750 755 -> 750"; do
    read -r kept_name kept_mode kept_want kept_report <<<"${kept_case}"
    kept_dir "${kept_name}" "${kept_mode}" "u:65533:rwx,m::r-x"
    [[ "${kept_name}" != kept-755 ]] || chgrp "${PROJECTS_GROUP}" "${proj}/${kept_name}"
    if ! entry_masked "${proj}/${kept_name}" user:65533:rwx r-x; then
        fail "fixture: ${kept_name} does not hold uid 65533's rwx entry at r-x -- the case is not evidence"; continue
    fi
    kept_start_group="$(stat -c '%G' "${proj}/${kept_name}")"
    kept_err="${TESTDIR}/${kept_name}.err" kept_rc=0
    setsid "${HELPER}" "${proj}/${kept_name}" < /dev/null > /dev/null 2>"${kept_err}" || kept_rc=$?
    kept_out="$(cat "${kept_err}")"
    if (( kept_rc == 0 )) && [[ "$(stat -c '%U:%G' "${proj}/${kept_name}")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" \
            && "$(perm "${proj}/${kept_name}")" == "${kept_want}" && "$(mask_of "${proj}/${kept_name}")" == r-x ]] \
            && entry_masked "${proj}/${kept_name}" user:65533:rwx r-x; then
        pass "a ${kept_mode} directory in ${kept_start_group} with uid 65533's rwx entry under r-x: exit 0, handed back to ${SANDBOX_GROUP}, ${kept_want}, the mask still r-x"
    else
        fail "the ${kept_mode} directory: exit ${kept_rc}, ended $(stat -c '%U:%G' "${proj}/${kept_name}") $(perm "${proj}/${kept_name}") mask $(mask_of "${proj}/${kept_name}")"
    fi
    assert_msg MSG-H4R4 "${kept_out}" "the ${kept_mode} directory whose mask the handback kept is reported"
    if command grep -qF "mode ${kept_report} --" <<<"${kept_out}" && command grep -qF "user:65533:rwx" <<<"${kept_out}" \
            && command grep -qF "with its ACL mask kept at r-x" <<<"${kept_out}"; then
        pass "its report names the entry, the mask it kept and the mode, ${kept_report}"
    else
        fail "its report: $(_san "${kept_out}")"
    fi
done
# A mask that allows write and search and withholds read from an entry holding it: the handback's rwx would add read,
# so the mask stays `-wx`, and the sandbox group, under that mask, still writes there.
kept_dir kept-wx 0730 "u:65533:rwx,m::-wx"
run "${proj}/kept-wx"
if [[ "$(mask_of "${proj}/kept-wx")" == -wx ]] && runuser -u "${SANDBOX_USER}" -- touch "${proj}/kept-wx/agent-file" 2>/dev/null; then
    pass "a mask of -wx withholding read from an entry is kept, and the sandbox group still writes in the directory"
else
    fail "the -wx directory: mask $(mask_of "${proj}/kept-wx"), and the sandbox account's write $( [[ -e "${proj}/kept-wx/agent-file" ]] && echo took || echo was refused)"
fi
# A secret-named directory takes the same decision: a directory is handed back shared, not quarantined.
kept_dir .env 0755 "u:65533:rwx,m::r-x"
kept_err="${TESTDIR}/secret-dir.err"; run "${proj}/.env" "${kept_err}"
if [[ "$(stat -c '%U:%G' "${proj}/.env")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" && "$(mask_of "${proj}/.env")" == r-x ]]; then
    pass "a secret-named directory with the same entry is handed back shared, its mask kept"
else
    fail "the secret-named directory ended $(stat -c '%U:%G' "${proj}/.env") $(perm "${proj}/.env") mask $(mask_of "${proj}/.env")"
fi
assert_msg MSG-H4R4 "$(cat "${kept_err}")" "the secret-named directory's kept mask is reported"
# The control: the same entry in effect under a mask of rwx is handed back as today, without a report.
kept_dir in-effect 0770 "u:65533:rwx,m::rwx"
kept_err="${TESTDIR}/in-effect.err"; run "${proj}/in-effect" "${kept_err}"
if [[ "$(stat -c '%U:%G' "${proj}/in-effect")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" && "$(perm "${proj}/in-effect")" == 770 ]] \
        && ! command grep -qx MSG-H4R4 "${kept_err}"; then
    pass "control: the same entry in effect is handed back as today, 770, with no report"
else
    fail "control: the directory with the entry in effect ended $(perm "${proj}/in-effect"): $(_san "$(cat "${kept_err}")")"
fi

# An ACL that does not read, and a write that does not take: neither is reachable on a host where root reads every ACL
# and writes every mode, so a copy of the installed helper with one call replaced by `false` runs as root over the same
# fixture, beside the installed helper's own run as the control. The ACL that does not read keeps the mask
# under MSG-Z4H5 at exit 0; the mode change that fails is reported under MSG-R6F8 at exit 1, apart from a kept mask.
helper_copy() {  # helper_copy <name> <perl-substitution> : a copy of the installed helper with one call replaced
    sed -e '1s|.*|#!/usr/bin/bash -p|' "${HELPER}" > "${TESTDIR}/$1"
    perl -pi -e "$2" "${TESTDIR}/$1"
}
helper_copy chown-unread 's{acl_text="\$\(getfacl }{acl_text="\$(false }'
helper_copy chown-chmod-fails 's{/usr/bin/chmod -- "\$\{chmod_arg\}"}{false -- "\$\{chmod_arg\}"}'
if command grep -q 'acl_text="$(false ' "${TESTDIR}/chown-unread" \
        && command grep -q 'false -- "${chmod_arg}"' "${TESTDIR}/chown-chmod-fails"; then
    pass "fixture: each copy carries its one replaced call"
    kept_dir unread 0755 "u:65533:rwx,m::r-x"
    rc=0; setsid bash -p "${TESTDIR}/chown-unread" "${proj}/unread" < /dev/null > /dev/null 2>"${TESTDIR}/unread.err" || rc=$?
    if (( rc == 0 )) && [[ "$(stat -c '%U:%G' "${proj}/unread")" == "${PROJECTS_USER}:${SANDBOX_GROUP}" \
            && "$(perm "${proj}/unread")" == 750 ]]; then
        pass "an ACL that does not read: handed back at exit 0, the group bits kept at r-x, 755 -> 750"
    else
        fail "an ACL that does not read: rc=${rc}, $(stat -c '%U:%G' "${proj}/unread") $(perm "${proj}/unread")"
    fi
    assert_msg MSG-Z4H5 "$(cat "${TESTDIR}/unread.err")" "the directory whose ACL did not read is reported"
    kept_dir write-fails 0755 "u:65533:rwx,m::r-x"
    rc=0; setsid bash -p "${TESTDIR}/chown-chmod-fails" "${proj}/write-fails" < /dev/null > /dev/null \
        2>"${TESTDIR}/write-fails.err" || rc=$?
    write_fails_out="$(cat "${TESTDIR}/write-fails.err")"
    if (( rc == 1 )); then
        pass "a mode change that fails exits 1"
    else
        fail "a mode change that fails exited ${rc}"
    fi
    assert_msg MSG-R6F8 "${write_fails_out}" "a mode change that fails is reported as a failure"
    if ! command grep -qx MSG-H4R4 <<<"${write_fails_out}" && command grep -qF "the mode change failed" <<<"${write_fails_out}"; then
        pass "the failure is reported apart from a kept mask, naming the change that failed"
    else
        fail "the failure's report: $(_san "${write_fails_out}")"
    fi
    kept_dir control-copy 0755
    rc=0; setsid "${HELPER}" "${proj}/control-copy" < /dev/null > /dev/null 2>&1 || rc=$?
    if (( rc == 0 )) && [[ "$(perm "${proj}/control-copy")" == 770 ]]; then
        pass "control: the installed helper hands a plain directory back at 770"
    else
        fail "control: the plain directory ended $(perm "${proj}/control-copy") at rc=${rc} -- the copies are not evidence"
    fi
else
    fail "fixture: a copy does not carry its replaced call -- the installed helper's text has moved"
fi

# The interactive preview, read on a pty: a directory's line names the mode it ends at with a raised mask and the one it
# ends at with its mask kept, since the decision reads the pinned inode after the line is printed.
if command -v python3 >/dev/null 2>&1; then
    kept_dir preview 0755 "u:65533:rwx,m::r-x"
    preview_seen="$(python3 -I - "${HELPER}" "${proj}/preview" <<'PY'
import os, pty, select, sys, time
helper, path = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execv(helper, [helper, path])
seen, deadline = b"", time.monotonic() + 15
while b"Apply?" not in seen and time.monotonic() < deadline:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            seen += os.read(fd, 4096)
        except OSError:
            break
os.write(fd, b"y\n")
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    if os.waitpid(pid, os.WNOHANG)[0]:
        break
    try:
        if select.select([fd], [], [], 0.5)[0]:
            seen += os.read(fd, 4096)
    except OSError:
        pass
else:
    os.kill(pid, 9)
sys.stdout.write(seen.decode("utf-8", "replace"))
PY
)"
    if command grep -qF "perms:  755 -> 770, or 750 if another account's ACL entry would gain a permission or the ACL cannot be verified" \
            <<<"${preview_seen}" && [[ "$(perm "${proj}/preview")" == 750 && "$(mask_of "${proj}/preview")" == r-x ]]; then
        pass "the preview names both modes, and the answered run keeps the mask at 750"
    else
        fail "the preview or its run: $(_san "${preview_seen}") -> $(perm "${proj}/preview") mask $(mask_of "${proj}/preview")"
    fi
else
    skip "the interactive preview" "python3 not installed"
fi

# ── A registry the grammar refuses: the target is left as it was ─────────────────────────
# The loader refuses a registry holding a line its grammar does not recognise, so the owner resolver does not cover any
# path and this helper acts on none; the same tree under the valid registry is the control that the case can act at all.
# The control runs second, so the refused run is read on the untouched tree.
ir="${TESTDIR}/invalid-registry"; mkdir -p "${ir}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ir}"; chmod 0755 "${ir}"
: > "${ir}/note.txt"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${ir}/note.txt"; chmod 0644 "${ir}/note.txt"
mk_allowlist "@ ${ir}" "@ relative/entry"
run "${ir}/note.txt"
if [[ "$(stat -c '%U' "${ir}/note.txt")" == "${SANDBOX_USER}" ]]; then
    pass "a registry holding a refused line hands no path back"
else
    fail "a registry holding a refused line: the file was handed back to $(stat -c '%U' "${ir}/note.txt")"
fi
mk_allowlist "@ ${ir}"
run "${ir}/note.txt"
if [[ "$(stat -c '%U' "${ir}/note.txt")" == "${PROJECTS_USER}" ]]; then
    pass "control: the same file under the valid registry is handed back"
else
    fail "control: the file stayed $(stat -c '%U' "${ir}/note.txt") -- the refusal above is not evidence"
fi

# ── A caller whose locale translates stat's type names ───────────────────────────────────────────────────────────────
# The helper decides on the type name stat prints, ahead of its pin and on the pinned descriptor, so it reads the name
# in the C locale: read in the caller's, a translated name does not match an accepted type, and the run exits 0
# with the path the sandbox account's, a secret-named one unquarantined among them. The same copy with the whole run
# under the C locale is the control.
section "ai-tools-chown: a caller whose locale translates stat's type names"
# make_translated_copy <file>: the installed helper with a `stat` that prints the type names as a translated locale does
# unless it runs under LC_ALL=C, inserted after the PATH line, which keeps a stub on PATH from the helper.
make_translated_copy() {
    local stub='stat() {
    if [[ "${LC_ALL:-}" == C ]]; then command stat "$@"; return; fi
    command stat "$@" | sed -e "s/directory\$/adresář/" -e "s/regular empty file\$/prázdný soubor/" \
        -e "s/regular file\$/běžný soubor/"
    return "${PIPESTATUS[0]}"
}'
    awk -v stub="${stub//\\/\\\\}" '{ print } /^export PATH$/ && !done { print stub; done = 1 }' "${HELPER}" > "$1"
}
# drive_translated_rows <label> <program> <env-argument...>: a project of its own, its rows named under <label>,
# <program> run over each path through `env` with the arguments.
drive_translated_rows() {
    local label="$1" program="$2" tree status name want; shift 2
    tree="${TESTDIR}/translated-${label%%[ ,]*}"
    mkdir -p "${tree}/made-directory"; : > "${tree}/empty.txt"; printf 'x\n' > "${tree}/notes.txt"; printf 'x\n' > "${tree}/.env"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${tree}"; chmod 0755 "${tree}"
    chown -R "${SANDBOX_USER}:${SANDBOX_GROUP}" "${tree}/made-directory" "${tree}/empty.txt" "${tree}/notes.txt" "${tree}/.env"
    chmod g-s "${tree}/made-directory"; chmod 0755 "${tree}/made-directory"
    chmod 0664 "${tree}/empty.txt" "${tree}/notes.txt" "${tree}/.env"
    mk_allowlist "@ ${tree}"
    for name in made-directory empty.txt notes.txt .env; do
        case "${name}" in
            made-directory) want="${PROJECTS_USER}:${SANDBOX_GROUP} 770" ;;
            .env)           want="${PROJECTS_USER}:${PROJECTS_GROUP} 600" ;;
            *)              want="${PROJECTS_USER}:${SANDBOX_GROUP} 660" ;;
        esac
        env "$@" AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-secret-patterns" \
            setsid bash -p "${program}" "${tree}/${name}" < /dev/null > /dev/null 2>&1 || true
        status=0; [[ "$(stat -c '%U:%G %a' "${tree}/${name}")" == "${want}" ]] || status=1
        report_row "${label}: ${name} is handed back at ${want##* } in its owner and group" "${status}" "$(stat -c '%U:%G %a' "${tree}/${name}")"
    done
}
make_translated_copy "${TESTDIR}/chown-translated"
stub_status=0; grep -qxF 'stat() {' "${TESTDIR}/chown-translated" || stub_status=1
report_row "fixture: the copy holds the translating stat" "${stub_status}" "no line of ${HELPER} reads: export PATH"
drive_translated_rows "translated type names" "${TESTDIR}/chown-translated" -u LC_ALL
drive_translated_rows "control, the run under C" "${TESTDIR}/chown-translated" LC_ALL=C
# The installed helper with the host's own stat, whose messages LANGUAGE translates under an English locale.
if select_translated_stat translated_locale translated_language "ai-tools-chown under LANGUAGE"; then
    drive_translated_rows "real stat under LANGUAGE" "${HELPER}" "LC_ALL=${translated_locale}" "LANGUAGE=${translated_language}"
fi

# ── One registry read, the owner resolution's ────────────────────────────────
# The helper matches the path against the arrays its owner resolution published. Each copy of the installed helper takes
# one inserted line, and its program text is compared with the installed one, so a copy an anchor no longer reaches
# fails here and not as a result of the row. insert_after <line-pattern> <text> <file>: the installed helper with <text>
# after the first line the pattern matches.
insert_after() {
    awk -v pattern="$1" -v text="$2" '{ print } $0 ~ pattern && !done { print text; done = 1 }' "${HELPER}" > "$3"
    status=0; ! cmp -s "${HELPER}" "$3" || status=1
    report_row "fixture: ${3##*/} carries its inserted line" "${status}" "no line of ${HELPER} matches ${1}"
}
# hand_back_copy <copy> <name>: make <name> as the sandbox account's file in the project, run the copy over it, and set
# copy_state to its owner ahead of the run, the copy's status, the owner after it and the copy's stderr.
hand_back_copy() {
    local path="${registry_tree}/$2" before rc=0 err
    printf 'x\n' > "${path}"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${path}"; chmod 0660 "${path}"
    before="$(stat -c '%U' "${path}")"
    err="$(setsid bash -p "$1" "${path}" < /dev/null 2>&1 >/dev/null)" || rc=$?
    copy_state="${before}|${rc}|$(stat -c '%U' "${path}")|${err}"
}
registry_tree="${TESTDIR}/registry-read"
mkdir -p "${registry_tree}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${registry_tree}"; chmod 0755 "${registry_tree}"
mk_allowlist "@ ${registry_tree}" "! ${registry_tree}/excluded"
export REGISTRY_READS="${TESTDIR}/registry-reads"

insert_after '^source "[$][{]OPERATOR_LIB[}]"' \
    'eval "counted_$(declare -f ai_tools_conf__load_allowlist)"; ai_tools_conf__load_allowlist() { echo read >> "${REGISTRY_READS}"; counted_ai_tools_conf__load_allowlist "$@"; }' \
    "${TESTDIR}/chown-counting"
: > "${REGISTRY_READS}"
hand_back_copy "${TESTDIR}/chown-counting" counted.txt
registry_reads="$(grep -c '' "${REGISTRY_READS}" || true)"
status=0; [[ "${copy_state}" == "${SANDBOX_USER}|0|${PROJECTS_USER}|" && "${registry_reads}" == 1 ]] || status=1
report_row "a handback reads the registry once" "${status}" "${registry_reads} read(s), ${copy_state}"

# Beside an operator.lib.sh that does not publish the arrays, the state an install passes through: the path stays
# the sandbox account's at exit 1. An empty stderr is part of the row, since an array counted while unset ends
# the helper at the same status under `set -u`, with bash's own message.
insert_after '^ai_tools_operator__resolve_owner "' ':' "${TESTDIR}/chown-published"
insert_after '^ai_tools_operator__resolve_owner "' \
    'unset AI_TOOLS_OPERATOR__RESOLVED_ALLOWED_DIRECTORIES AI_TOOLS_OPERATOR__RESOLVED_EXCLUSION_PATTERNS' "${TESTDIR}/chown-unpublished"
hand_back_copy "${TESTDIR}/chown-published" published.txt
status=0; [[ "${copy_state}" == "${SANDBOX_USER}|0|${PROJECTS_USER}|" ]] || status=1
report_row "control: the copy with the published arrays hands the file back" "${status}" "${copy_state}"
hand_back_copy "${TESTDIR}/chown-unpublished" unpublished.txt
status=0; [[ "${copy_state}" == "${SANDBOX_USER}|1|${SANDBOX_USER}|" ]] || status=1
report_row "a library that does not publish the registry's arrays leaves the file sandbox-owned at exit 1" "${status}" "${copy_state}"

finish
