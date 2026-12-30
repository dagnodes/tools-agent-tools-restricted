#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/lockdown.sh
# Hermetic unit tests for the deployed ai-tools-lockdown helper: the PROACTIVE secret sweep. Unlike ai-tools-chown
# (reactive, agent-owned paths only), lockdown locks down EVERY secret-named path under an allowed project -- including
# pre-existing user-owned ones the agent could otherwise read -- setting files 600, directories 700, owner <you>:<you>.
# It operates on the DIRECTORY argument, or the CWD without one, honours the same allowlist + '!'-exclusions, prunes
# only the `.git` subtrees git names itself, refuses to run as the sandbox account, and applies through a pinned fd. Run
# against a /tmp testdir with a dummy allowlist (AI_TOOLS_ALLOWLIST override) as root.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-lockdown"
section "ai-tools-lockdown: proactive secret sweep (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-lockdown" "not installed at ${HELPER}"; finish; exit
fi

mktestdir
proj="${TESTDIR}/proj"
mkdir -p "${proj}/secrets" "${proj}/vendor" "${proj}/.git/hooks" "${proj}/.git/refs/heads" "${proj}/.git/objects/aa"
chmod 0755 "${TESTDIR}" "${proj}"
# Every directory mkdir made takes its mode here: under a host umask of 077 it would be born owner-only, which the seal
# pass reads as the operator's seal, so a fixture left to the umask differs from host to host.
chmod 0755 "${proj}/vendor" "${proj}/.git" "${proj}/.git/hooks" "${proj}/.git/refs" "${proj}/.git/refs/heads" \
    "${proj}/.git/objects" "${proj}/.git/objects/aa"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/.git"

# Pre-existing, user-owned fixtures -- the case ai-tools-chown's owner guard skips, since it acts only on a path
# the sandbox account currently owns, which is what lockdown exists to cover. Secret-named file + dir, an ordinary file,
# a secret under a '!'-excluded subtree, and three under .git: one where an operator or a template writes (hooks), two
# where git names the entries itself (refs, objects), which the walk prunes.
mk_secret() { : > "$1"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"; chmod 0644 "$1"; }
mk_secret "${proj}/.env"                                            # secret file
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/secrets"; chmod 0755 "${proj}/secrets"  # secret dir
: > "${proj}/secrets/inner"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}/secrets/inner"
mk_secret "${proj}/README.md" && chmod 0644 "${proj}/README.md"     # ordinary (non-secret name)
mk_secret "${proj}/vendor/.npmrc"                                   # secret under '!'-excluded
mk_secret "${proj}/.git/hooks/deploy.pem"                           # secret under .git, operator-written
mk_secret "${proj}/.git/refs/heads/foo.key"                         # a ref git names: pruned
mk_secret "${proj}/.git/objects/aa/bb.key"                          # an object git names: pruned
# A secret carrying the residue a file born inside a claimed tree would have: the project's inherited group ACL entry.
# chmod alone only masks it, so the lock has to remove it. Kept on its own fixture because `setfacl -m` recalculates
# the mask, which moves the visible mode bits.
residue_acl=false
if command -v setfacl >/dev/null 2>&1; then
    mk_secret "${proj}/residue.key"
    if setfacl -m "group:${SANDBOX_GROUP}:rwX" "${proj}/residue.key" 2>/dev/null; then
        residue_acl=true
    fi
fi
# Owner-only, NON-secret fixtures: the paths an operator seals by MODE rather than by name, which no pattern reaches.
# Built in the real order -- the ACL arrives by inheritance first, the operator's chmod comes after -- so the entry is
# present but masked, as on a path created inside a claimed tree.
seal_fx=false
if command -v setfacl >/dev/null 2>&1; then
    mkdir -p "${proj}/privatedir"
    : > "${proj}/notes.txt"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${proj}/privatedir" "${proj}/notes.txt"
    if setfacl -m "group:${SANDBOX_GROUP}:rwX" \
            "${proj}/privatedir" "${proj}/notes.txt" 2>/dev/null; then
        setfacl -d -m "group:${SANDBOX_GROUP}:rwX" "${proj}/privatedir" 2>/dev/null || true
        seal_fx=true
    fi
    chmod 2700 "${proj}/privatedir"
    chmod 0600 "${proj}/notes.txt"
fi
# A sandbox clone as ai-tools.projects.clone hands it to the secret gate: owner-only throughout, since the CLI runs
# the clone under a pinned `umask 077`; grouped to the sandbox account by the setgid clone area; carrying a checked-in
# secret and a depth-one directory.
clone="${TESTDIR}/clone"
mkdir -p "${clone}/src"
: > "${clone}/.env"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${clone}"
chmod 2700 "${clone}" "${clone}/src"
chmod 0600 "${clone}/.env"
mk_allowlist "@ ${proj}" "! ${proj}/vendor" "@ ${clone}"
# The shipped secret set classifies every case: the loader's file hook names a path that does not exist, so no case
# reads the projects user's own secret-patterns. A case that drives a file of its own sets the hook for that run
# and restores this one.
readonly SHIPPED_SET_FILE="${TESTDIR}/no-secret-patterns"
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"

# Run the deployed helper in <cwd> (it acts on pwd), non-interactive (`--yes`), never aborting the suite. Captures
# combined output to <outfile>; sets the global LD_RC to its exit code.
run_ld() {  # <cwd> <outfile> [args...]
    local cwd="$1" out="$2"; shift 2
    ( cd "${cwd}" && "${HELPER}" "$@" ) < /dev/null > "${out}" 2>&1 && LD_RC=0 || LD_RC=$?
}

# (1) Dry-run reports the secret but does not change a path.
out="${TESTDIR}/dry"
run_ld "${proj}" "${out}" --dry-run
if [[ "$(stat -c '%U:%G' "${proj}/.env")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/.env")" == 644 ]] \
        && grep -q "${proj}/.env" "${out}"; then
    pass "dry-run lists the secret and makes no changes (.env stays ${PROJECTS_USER}:${PROJECTS_GROUP} 644)"
else
    fail "dry-run altered .env or did not report it: $(stat -c '%U:%G' "${proj}/.env") $(perm "${proj}/.env")"
fi

# (1b) The dry run covers the SEAL pass too, not just the secret lock. An apply strips residue
#      from paths sealed by MODE, so a preview that showed only the secret half would understate
#      what the operator is about to authorize -- and the seal half is the one that touches paths
#      they never named. Each hit says what it carries, and the tree is byte-for-byte untouched:
#      setgid still set, group still the sandbox's, ACL entry still there.
if ${seal_fx}; then
    if grep -q 'privatedir' "${out}" \
            && [[ "$(stat -c '%a %G' "${proj}/privatedir")" == "2700 ${SANDBOX_GROUP}" ]] \
            && grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${proj}/privatedir" 2>/dev/null)"; then
        pass "dry-run reports the seal pass and strips nothing (privatedir keeps setgid, group and ACL)"
    else
        fail "dry-run seal preview missing or it mutated privatedir: $(stat -c '%a %G' "${proj}/privatedir")"
    fi
else
    skip "dry-run seal preview" "ACL fixture unavailable"
fi

# (2) Apply: lock down the tree.
run_ld "${proj}" "${TESTDIR}/apply" --yes
if [[ "${LD_RC}" -ne 0 ]]; then
    fail "lockdown --yes exited ${LD_RC}: $(cat "${TESTDIR}/apply")"
fi

# (2a) Secret file -> <you>:<you> 600. The owner's OWN group, not the sandbox group: at 600 the
#      group does not grant access either way, but leaving it as SANDBOX_GROUP would hand the file back
#      to the agent the moment the mode was widened. Same target ai-tools-chown uses on write.
if [[ "$(stat -c '%U:%G' "${proj}/.env")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/.env")" == 600 ]]; then
    pass "secret file -> ${PROJECTS_USER}:${PROJECTS_GROUP} 600 (agent read revoked)"
else
    fail "secret file ended $(stat -c '%U:%G' "${proj}/.env") $(perm "${proj}/.env")"
fi

# (2b) Secret directory -> <you>:<you> 700.
if [[ "$(stat -c '%U:%G' "${proj}/secrets")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/secrets")" == 700 ]]; then
    pass "secret dir -> ${PROJECTS_USER}:${PROJECTS_GROUP} 700"
else
    fail "secret dir ended $(stat -c '%U:%G' "${proj}/secrets") $(perm "${proj}/secrets")"
fi

# (2c) A locked secret does not keep a sandbox ACL entry: chmod 600 masks the inherited entry but does
#      not remove it, so widening the mode later would re-expose the secret.
if ${residue_acl}; then
    if grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${proj}/residue.key" 2>/dev/null)"; then
        fail "a locked secret still carries a group:${SANDBOX_GROUP} ACL entry"
    else
        pass "a locked secret's inherited group:${SANDBOX_GROUP} ACL entry is removed"
    fi
    if [[ "$(perm "${proj}/residue.key")" == 600 ]]; then
        pass "stripping the entry leaves the locked secret at 600 (mask not recalculated)"
    else
        fail "locked secret ended $(perm "${proj}/residue.key"), expected 600"
    fi
else
    skip "locked-secret ACL strip" "setfacl unavailable"
fi

# (2c) Ordinary file is left untouched.
if [[ "$(stat -c '%U:%G' "${proj}/README.md")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/README.md")" == 644 ]]; then
    pass "ordinary (non-secret) file is left untouched"
else
    fail "ordinary file altered: $(stat -c '%U:%G' "${proj}/README.md") $(perm "${proj}/README.md")"
fi

# (2d) '!'-excluded secret is skipped.
if [[ "$(stat -c '%U:%G' "${proj}/vendor/.npmrc")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/vendor/.npmrc")" == 644 ]]; then
    pass "'!'-excluded secret is left untouched"
else
    fail "excluded secret was locked: $(stat -c '%U:%G' "${proj}/vendor/.npmrc") $(perm "${proj}/vendor/.npmrc")"
fi

# (2e) .git is walked where an operator writes into it and pruned where git names the entries: a hooks file is
#      locked, a ref and an object named like a secret are left as they were (a ref locked owner-only would refuse
#      git to the agent).
if [[ "$(stat -c '%U:%G' "${proj}/.git/hooks/deploy.pem")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${proj}/.git/hooks/deploy.pem")" == 600 ]]; then
    pass "secret under .git/hooks is locked"
else
    fail ".git/hooks secret ended $(stat -c '%U:%G' "${proj}/.git/hooks/deploy.pem") $(perm "${proj}/.git/hooks/deploy.pem")"
fi
git_pruned_ok=true
for p in "${proj}/.git/refs/heads/foo.key" "${proj}/.git/objects/aa/bb.key"; do
    [[ "$(perm "${p}")" == 644 ]] || { fail "pruned .git path was locked: ${p#"${proj}"/} $(perm "${p}")"; git_pruned_ok=false; }
done
${git_pruned_ok} && pass "secret-named entries under .git/refs and .git/objects are left untouched"

# (3) A non-allowlisted CWD is refused (non-zero), and its secret is untouched.
mk_secret "${TESTDIR}/.env"                       # TESTDIR itself is NOT in the allowlist
run_ld "${TESTDIR}" "${TESTDIR}/refuse" --yes
if [[ "${LD_RC}" -ne 0 ]] && [[ "$(perm "${TESTDIR}/.env")" == 644 ]]; then
    pass "refuses a non-allowlisted CWD (non-zero, nothing changed)"
else
    fail "non-allowlisted CWD not refused (rc=${LD_RC}) or .env changed: $(cat "${TESTDIR}/refuse")"
fi
assert_msg MSG-K8Z6 "$(cat "${TESTDIR}/refuse")" "the refusal names the unresolved project by its code"

# (4) Refuses to run as the sandbox account (guard fires before any change). A fresh secret
#     created for this case stays untouched.
mk_secret "${proj}/fresh.key"
( cd "${proj}" && SUDO_USER="${SANDBOX_USER}" "${HELPER}" --yes ) < /dev/null > "${TESTDIR}/asagent" 2>&1 \
    && agent_rc=0 || agent_rc=$?
# The mode is what distinguishes "refused" from "locked" here: a locked secret is now owned <you>:<you> too,
# so ownership alone no longer tells the two apart.
if [[ "${agent_rc}" -ne 0 ]] \
        && [[ "$(perm "${proj}/fresh.key")" == 644 ]] \
        && [[ "$(stat -c '%U:%G' "${proj}/fresh.key")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" ]]; then
    pass "refuses to run as the sandbox account (no changes made)"
else
    fail "did not refuse the sandbox account (rc=${agent_rc}) or fresh.key changed: $(cat "${TESTDIR}/asagent")"
fi
assert_msg MSG-M8A8 "$(cat "${TESTDIR}/asagent")" "the sandbox-account refusal carries its code"

# (5) The seal pass: a NON-secret path the operator sealed by mode has its residue stripped even
#     though no pattern matches its name, so a path sealed after the claim is cleaned up here
#     rather than waiting for the next claim. Asserted on the run from (2).
if ${seal_fx}; then
    dm="$(stat -c '%a' "${proj}/privatedir")"
    if (( (8#${dm} & 8#2000) == 0 )) && [[ "$(perm "${proj}/privatedir")" == 700 ]]; then
        pass "a sealed non-secret dir loses its setgid bit and keeps mode 700"
    else
        fail "sealed dir ended mode ${dm}, expected setgid cleared and 700"
    fi
    if [[ "$(stat -c '%G' "${proj}/privatedir")" != "${SANDBOX_GROUP}" ]]; then
        pass "a sealed non-secret dir is moved off group ${SANDBOX_GROUP}"
    else
        fail "a sealed dir is still group ${SANDBOX_GROUP}"
    fi
    if grep -q "^\(default:\)\?group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${proj}/privatedir" 2>/dev/null)"; then
        fail "a sealed dir kept its sandbox ACL entries"
    else
        pass "a sealed dir's access and default sandbox ACL entries are removed"
    fi
    if [[ "$(perm "${proj}/notes.txt")" == 600 ]] \
            && ! grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${proj}/notes.txt" 2>/dev/null)"; then
        pass "a sealed non-secret file is stripped and stays 600"
    else
        fail "sealed file ended $(perm "${proj}/notes.txt") $(stat -c '%U:%G' "${proj}/notes.txt")"
    fi
else
    skip "owner-only seal pass" "setfacl unavailable"
fi

# (6) The seal enumeration leaves the target directory itself alone. The CLI's pinned `umask 077` makes a clone
#     owner-only throughout, so with the root on the seal list an apply on a tip commit holding a secret would clear
#     the root's setgid bit and move its group off the sandbox account's, both of which the clone root keeps from
#     the clone area. The root keeps its mode and group, the pass does not
#     descend into it (the depth-one directory keeps both too), and the secret inside is still locked.
run_ld "${clone}" "${TESTDIR}/clone-apply" --yes
if [[ "${LD_RC}" -ne 0 ]]; then
    fail "lockdown --yes on the clone exited ${LD_RC}: $(cat "${TESTDIR}/clone-apply")"
fi
if [[ "$(stat -c '%a %G' "${clone}")" == "2700 ${SANDBOX_GROUP}" ]]; then
    pass "an owner-only clone root keeps its setgid bit and group ${SANDBOX_GROUP} (the target is not sealed)"
else
    fail "the clone root ended $(stat -c '%a %G' "${clone}"), expected 2700 ${SANDBOX_GROUP}"
fi
if [[ "$(stat -c '%a %G' "${clone}/src")" == "2700 ${SANDBOX_GROUP}" ]]; then
    pass "the pass does not descend into an owner-only root (the depth-one dir keeps setgid and group)"
else
    fail "the depth-one dir ended $(stat -c '%a %G' "${clone}/src"), expected 2700 ${SANDBOX_GROUP}"
fi
if [[ "$(stat -c '%U:%G' "${clone}/.env")" == "${PROJECTS_USER}:${PROJECTS_GROUP}" && "$(perm "${clone}/.env")" == 600 ]]; then
    pass "the secret inside the owner-only clone is still locked to ${PROJECTS_USER}:${PROJECTS_GROUP} 600"
else
    fail "the clone's secret ended $(stat -c '%U:%G' "${clone}/.env") $(perm "${clone}/.env")"
fi

# (7) `--gate`, the claim's one call: stdout carries every secret-matching path NUL-terminated and no other byte, since
#     the claim reads it back as the list it keeps out of the clone's shared access; the page on stderr names each path
#     relative to the project and closes on one summary line. Without a terminal the question takes its default, yes.
#     A tree with no secret leaves stdout empty, including the line the helper prints when there is no path to act
#     on. `--dry-run` beside it is refused before the scan, since a dry run exits 0 with the paths listed and none
#     locked; `--gate` is left out of the helper's usage text and is refused the same way when typed.
gate="${proj}/gatecase"
mkdir -p "${gate}"; : > "${gate}/.env"; : > "${gate}/plain.txt"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${gate}"; chmod 0755 "${gate}"; chmod 0644 "${gate}/.env" "${gate}/plain.txt"
run_gate() {  # <cwd> -- the helper under --gate with no terminal: stdout to gate.out, stderr to gate.err, exit to LD_RC
    ( cd "$1" && setsid -w "${HELPER}" --gate ) < /dev/null > "${TESTDIR}/gate.out" 2> "${TESTDIR}/gate.err" \
        && LD_RC=0 || LD_RC=$?
}
run_gate "${gate}"
if (( LD_RC == 0 )) && cmp -s "${TESTDIR}/gate.out" <(printf '%s\0' "${gate}/.env"); then
    pass "--gate writes the secret-matching path to stdout NUL-terminated, and no other byte"
else
    fail "--gate stdout: rc=${LD_RC}: $(od -c "${TESTDIR}/gate.out" | awk 'NR <= 3')"
fi
if grep -qE '^ +\[file\] \.env$' "${TESTDIR}/gate.err" && grep -q 'locked 1 path(s)' "${TESTDIR}/gate.err" \
        && [[ "$(perm "${gate}/.env")" == 600 ]]; then
    pass "--gate lists the path relative to the project, locks it without a terminal, and summarizes in one line"
else
    fail "--gate page or lock: $(perm "${gate}/.env"): $(tr '\n' '|' < "${TESTDIR}/gate.err")"
fi
rm -f "${gate}/.env"
run_gate "${gate}"
if (( LD_RC == 0 )) && [[ ! -s "${TESTDIR}/gate.out" ]]; then
    pass "--gate over a tree with no secret writes nothing to stdout"
else
    fail "--gate with no secret: rc=${LD_RC}: $(od -c "${TESTDIR}/gate.out" | awk 'NR <= 3')"
fi
: > "${gate}/.env"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${gate}/.env"; chmod 0644 "${gate}/.env"
( cd "${gate}" && setsid -w "${HELPER}" --gate --dry-run ) < /dev/null > "${TESTDIR}/gate.out" 2> "${TESTDIR}/gate.err" \
    && LD_RC=0 || LD_RC=$?
assert_msg MSG-G8S6 "$(cat "${TESTDIR}/gate.err")" "--gate with --dry-run is refused"
if (( LD_RC == 2 )) && [[ ! -s "${TESTDIR}/gate.out" && "$(perm "${gate}/.env")" == 644 ]]; then
    pass "--gate with --dry-run exits 2 with no path written and no file changed"
else
    fail "--gate --dry-run: rc=${LD_RC}, .env $(perm "${gate}/.env"): $(od -c "${TESTDIR}/gate.out" | awk 'NR <= 2')"
fi
# A dry run neither changes a path nor asks, so `--yes` beside it is refused with the usage status, not ignored.
( cd "${gate}" && "${HELPER}" --dry-run --yes ) < /dev/null > "${TESTDIR}/gate.err" 2>&1 && LD_RC=0 || LD_RC=$?
assert_msg MSG-P5P8 "$(cat "${TESTDIR}/gate.err")" "--dry-run with --yes is refused"
if (( LD_RC == 2 )) && [[ "$(perm "${gate}/.env")" == 644 ]]; then
    pass "--dry-run with --yes exits 2 and changes no file"
else
    fail "--dry-run --yes: rc=${LD_RC}, .env $(perm "${gate}/.env")"
fi
# A secret the lock cannot take -- hardlinked, so a chmod would reach its other name outside the tree -- is named,
# and the run exits non-zero: the claim's gate grants access only on 0, so a tree holding it is not opened.
ln "${gate}/.env" "${TESTDIR}/env-second-name"
run_gate "${gate}"
assert_msg MSG-T2J8 "$(cat "${TESTDIR}/gate.err")" "an unlocked secret-matching path fails the run"
if (( LD_RC == 1 )) && grep -q 'not locked: .env' "${TESTDIR}/gate.err" && [[ "$(perm "${gate}/.env")" == 644 ]]; then
    pass "--gate over a hardlinked secret names it, leaves it as it was, and exits 1"
else
    fail "--gate over a hardlinked secret: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/gate.err")"
fi
rm -f "${TESTDIR}/env-second-name"

# (8) The walk does not take a skip list: a secret under a heavy tree the claim's walks skip is found and locked, since
#     the root's traversal, the tree's world bits and the relabel reach it and the clone's normalize opens it. The tree
#     is `.venv`, which the shipped set does not exempt; one under `node_modules`, which it does, is left as it was.
full="${proj}/heavycase"
mkdir -p "${full}/.venv" "${full}/node_modules"; : > "${full}/.venv/.env"; : > "${full}/node_modules/.env"
: > "${full}/plain.txt"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${full}"
chmod 0755 "${full}" "${full}/.venv" "${full}/node_modules"
chmod 0644 "${full}/.venv/.env" "${full}/node_modules/.env" "${full}/plain.txt"
run_gate "${full}"
if (( LD_RC == 0 )) && cmp -s "${TESTDIR}/gate.out" <(printf '%s\0' "${full}/.venv/.env") \
        && [[ "$(perm "${full}/.venv/.env")" == 600 && "$(perm "${full}/node_modules/.env")" == 644 ]]; then
    pass "--gate finds and locks a secret under .venv, writes its path to stdout, and leaves node_modules' as it was"
else
    fail "--gate over .venv and node_modules: rc=${LD_RC}, .venv/.env $(perm "${full}/.venv/.env"), node_modules/.env $(perm "${full}/node_modules/.env"): $(tr '\n' '|' < "${TESTDIR}/gate.err")"
fi

# (9) The gate does not read ACL entries: a secret under a directory the claim's walks leave for another account's
#     masked entry is found and locked as anywhere else, so the claim's later steps leave it sealed.
left="${proj}/leftcase"
mkdir -p "${left}/shared"; : > "${left}/shared/.env"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${left}"
chmod 0750 "${left}" "${left}/shared"; chmod 0644 "${left}/shared/.env"
setfacl -n -m "u:65533:rwx,m::r-x" "${left}/shared"
run_gate "${left}"
if (( LD_RC == 0 )) && cmp -s "${TESTDIR}/gate.out" <(printf '%s\0' "${left}/shared/.env") \
        && [[ "$(perm "${left}/shared/.env")" == 600 ]]; then
    pass "--gate locks a secret under a directory holding another account's masked entry"
else
    fail "--gate under a left directory: rc=${LD_RC}, .env $(perm "${left}/shared/.env"): $(tr '\n' '|' < "${TESTDIR}/gate.err")"
fi

# A secret-patterns file that is present and cannot be read refuses the sweep before its first write (exit 1,
# under the library's code): a sweep on the baseline would skip the names the operator wrote, and a `--gate` caller
# reads exit 0 as every secret locked. Driven through the loader's file hook at a directory, the one unreadable state
# root meets on any host; the secret is read back at the mode it had.
unread="${TESTDIR}/unread"
mkdir -p "${unread}"; chmod 0755 "${unread}"
mk_allowlist "@ ${proj}" "@ ${full}" "@ ${unread}"
mk_secret "${unread}/.env"
mkdir -p "${TESTDIR}/patterns-dir"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir"
run_ld "${unread}" "${TESTDIR}/unread-out" --yes
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"
if (( LD_RC == 1 )) && [[ "$(perm "${unread}/.env")" == 644 ]]; then
    pass "an unreadable secret-patterns file refuses the sweep (exit 1) and locks no path"
else
    fail "an unreadable secret-patterns file: rc=${LD_RC}, .env $(perm "${unread}/.env") (want 1, 644)"
fi
assert_msg MSG-S4T9 "$(cat "${TESTDIR}/unread-out")" "the refusal names the unreadable file under the library's code"

# ── A pinned path whose ancestor is a symlink ────────────────────────────────
# The state ai_tools_safe_paths__is_pinned_fd_at_path refuses (safe-paths.lib.sh), driven through _safe_apply read
# out of the installed helper as text, since the walk never emits it. The directory outside keeps its mode; the same
# function on a real path is the control that it still locks.
section "ai-tools-lockdown: a pinned path whose ancestor is a symlink"
pin_proj="${TESTDIR}/pin-proj"; pin_outside="${TESTDIR}/pin-outside"
mkdir -p "${pin_proj}/real" "${pin_outside}/inside"
ln -s "${pin_outside}" "${pin_proj}/link"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${pin_proj}" "${pin_outside}"
chmod 0750 "${pin_proj}" "${pin_proj}/real" "${pin_outside}" "${pin_outside}/inside"
read_functions safe_apply_text "${HELPER}" _safe_apply || { finish; exit 1; }
# drive_safe_apply <dir> : _safe_apply from the installed helper, in a subshell holding the globals it reads.
drive_safe_apply() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        warn() { printf '%s\n' "$*" >&2; }
        ai_tools_log__structured() { :; }
        ai_tools_log__sanitize() { printf '%s' "$1"; }
        OWNER="${PROJECTS_USER}:${PROJECTS_GROUP}"; GATE=false
        eval "${safe_apply_text}"
        _safe_apply "$1" 2>/dev/null
    )
}
rc=0; drive_safe_apply "${pin_proj}/real" || rc=$?
if (( rc == 0 )) && [[ "$(perm "${pin_proj}/real")" == 700 ]]; then
    pass "control: the extracted function locks a directory at its real path"
else
    fail "control: rc=${rc}, real is $(perm "${pin_proj}/real") -- the refusal below is not evidence"
fi
rc=0; drive_safe_apply "${pin_proj}/link/inside" || rc=$?
if (( rc != 0 )) && [[ "$(perm "${pin_outside}/inside")" == 750 ]]; then
    pass "a directory reached through a symlinked ancestor is refused and left as it was"
else
    fail "symlinked ancestor: rc=${rc}, the directory outside is $(perm "${pin_outside}/inside") (want a refusal, 750)"
fi

# ── The project named by its argument ────────────────────────────────────────────────────
# The helper takes the project directory as an argument, the working directory being the default, so a caller
# that cannot enter the tree still gates it. Two trees alike: the working-directory form over one is the control,
# and the argument form from `/` over the other must lock the same paths. A relative argument resolves from the working
# directory, `--gate` with the argument writes the NUL list, a second directory and a path that is not a directory are
# refused under their codes with no path changed, and a 0750 project gated from `/` completes.
arg_tree() {  # arg_tree <dir>: a project holding a secret-named file and a secret-named directory
    mkdir -p "$1/secrets"; mk_secret "$1/.env"; : > "$1/plain.txt"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"; chmod 0755 "$1" "$1/secrets"; chmod 0644 "$1/plain.txt"
}
arg_cwd="${TESTDIR}/arg-cwd"; arg_named="${TESTDIR}/arg-named"; arg_rel="${TESTDIR}/arg-rel"
arg_gate="${TESTDIR}/arg-gate"; arg_closed="${TESTDIR}/arg-closed"
for arg_dir in "${arg_cwd}" "${arg_named}" "${arg_rel}" "${arg_gate}" "${arg_closed}"; do arg_tree "${arg_dir}"; done
chmod 0750 "${arg_closed}"
mk_allowlist "@ ${arg_cwd}" "@ ${arg_named}" "@ ${arg_rel}" "@ ${arg_gate}" "@ ${arg_closed}"
arg_modes() { stat -c '%a %U:%G' -- "$1/.env" "$1/secrets" "$1/plain.txt" | tr '\n' '|'; }
run_ld "${arg_cwd}" "${TESTDIR}/arg-cwd.out" --yes
arg_want="$(arg_modes "${arg_cwd}")"
if (( LD_RC == 0 )) && [[ "$(perm "${arg_cwd}/.env")" == 600 ]]; then
    pass "control: the working-directory form locks the tree (${arg_want})"
else
    fail "control: the working-directory form exited ${LD_RC}, .env $(perm "${arg_cwd}/.env") -- the cases below prove nothing"
fi
run_ld / "${TESTDIR}/arg-named.out" --yes "${arg_named}"
if (( LD_RC == 0 )) && [[ "$(arg_modes "${arg_named}")" == "${arg_want}" ]]; then
    pass "the argument form from / locks the same paths as the working-directory form"
else
    fail "the argument form exited ${LD_RC} with '$(arg_modes "${arg_named}")', want '${arg_want}'"
fi
run_ld "${TESTDIR}" "${TESTDIR}/arg-rel.out" --yes -- "${arg_rel##*/}"
if (( LD_RC == 0 )) && [[ "$(arg_modes "${arg_rel}")" == "${arg_want}" ]]; then
    pass "a relative argument resolves from the working directory"
else
    fail "the relative argument exited ${LD_RC} with '$(arg_modes "${arg_rel}")'"
fi
( cd / && setsid -w "${HELPER}" --gate -- "${arg_gate}" ) < /dev/null > "${TESTDIR}/arg-gate.out" 2>/dev/null \
    && LD_RC=0 || LD_RC=$?
# The helper writes the paths in its walk's order, so both lists are compared sorted.
if (( LD_RC == 0 )) && cmp -s <(sort -z "${TESTDIR}/arg-gate.out") \
        <(printf '%s\0' "${arg_gate}/.env" "${arg_gate}/secrets" | sort -z); then
    pass "--gate with the argument writes the secret-matching paths NUL-terminated"
else
    fail "--gate with the argument: rc=${LD_RC}: $(od -c "${TESTDIR}/arg-gate.out" | awk 'NR <= 3')"
fi
( cd / && setsid -w "${HELPER}" --gate -- "${arg_closed}" ) < /dev/null > "${TESTDIR}/arg-closed.out" 2>/dev/null \
    && LD_RC=0 || LD_RC=$?
if (( LD_RC == 0 )) && [[ "$(perm "${arg_closed}/.env")" == 600 ]]; then
    pass "--gate over a 0750 project named from / completes, with no cd into the tree"
else
    fail "--gate over a 0750 project from /: rc=${LD_RC}, .env $(perm "${arg_closed}/.env")"
fi
arg_tree "${TESTDIR}/arg-second"; mk_allowlist "@ ${TESTDIR}/arg-second" "@ ${arg_cwd}"
run_ld / "${TESTDIR}/arg-second.out" --yes "${TESTDIR}/arg-second" "${arg_cwd}"
if (( LD_RC == 2 )) && grep -qxF MSG-G3M8 "${TESTDIR}/arg-second.out" && [[ "$(perm "${TESTDIR}/arg-second/.env")" == 644 ]]; then
    pass "a second directory is refused with the usage status under its code, no path changed"
else
    fail "a second directory: rc=${LD_RC}, .env $(perm "${TESTDIR}/arg-second/.env"): $(tr '\n' '|' < "${TESTDIR}/arg-second.out")"
fi
run_ld / "${TESTDIR}/arg-file.out" --yes "${TESTDIR}/arg-second/plain.txt"
if (( LD_RC != 0 )) && grep -qxF MSG-H3X3 "${TESTDIR}/arg-file.out" && [[ "$(perm "${TESTDIR}/arg-second/.env")" == 644 ]]; then
    pass "a path that is not a directory is refused under its code, no path changed"
else
    fail "a non-directory: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/arg-file.out")"
fi

# ── A registry the grammar refuses: the target is left as it was ─────────────────────────
# The loader refuses a registry holding a line its grammar does not recognise, so the owner resolver does not cover any
# path and this helper acts on none; the same tree under the valid registry is the control that the case can act at all.
# The control runs second, so the refused run is read on the untouched tree.
ir="${TESTDIR}/invalid-registry"; mkdir -p "${ir}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ir}"; chmod 0755 "${ir}"
mk_secret "${ir}/.env"
mk_allowlist "@ ${ir}" "@ relative/entry"
run_ld "${ir}" "${TESTDIR}/invalid-registry.out" --yes
if (( LD_RC != 0 )) && [[ "$(perm "${ir}/.env")" == 644 ]]; then
    pass "a registry holding a refused line: the lockdown refuses and locks no path"
else
    fail "a registry holding a refused line: rc=${LD_RC}, .env is $(perm "${ir}/.env") (want a refusal, 644)"
fi
mk_allowlist "@ ${ir}"
run_ld "${ir}" "${TESTDIR}/invalid-registry.out" --yes
if (( LD_RC == 0 )) && [[ "$(perm "${ir}/.env")" == 600 ]]; then
    pass "control: the same tree under the valid registry is locked"
else
    fail "control: rc=${LD_RC}, .env is $(perm "${ir}/.env") -- the refusal above is not evidence"
fi


# ── A '!' line in the operator's secret-patterns ─────────────────────────
# An exempt path is not locked: a secret-named file under the '!' line keeps its mode while the same name beside it is
# locked, the control. The seal pass takes an exempt owner-only file as it takes any owner-only path, so the preview
# lists it under [seal] and not among the secret-matching paths. A file the loader refuses for a '!' line refuses
# the sweep before its first write, under the line's code.
ex="${TESTDIR}/exempt"; ex_dir="${ex}/fixtures"
mkdir -p "${ex_dir}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ex}" "${ex_dir}"; chmod 0755 "${ex}" "${ex_dir}"
mk_secret "${ex}/.env"; mk_secret "${ex_dir}/.env"
: > "${ex_dir}/.env.sealed"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${ex_dir}/.env.sealed"; chmod 0600 "${ex_dir}/.env.sealed"
mk_allowlist "@ ${ex}"
printf '.env*\n!%s\n' "${ex_dir}" > "${TESTDIR}/patterns-exempt"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt"
run_ld "${ex}" "${TESTDIR}/exempt-dry" --dry-run
if (( LD_RC == 0 )) && grep -qF "[file] ${ex}/.env" "${TESTDIR}/exempt-dry" \
        && ! grep -qF "[file] ${ex_dir}/" "${TESTDIR}/exempt-dry" \
        && grep -qF "[seal] ${ex_dir}/.env.sealed" "${TESTDIR}/exempt-dry"; then
    pass "the preview lists the secret beside the exemption, not the ones under it, and seals the exempt owner-only file"
else
    fail "the preview over a '!' line: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/exempt-dry")"
fi
run_ld "${ex}" "${TESTDIR}/exempt-apply" --yes
if (( LD_RC == 0 )) && [[ "$(perm "${ex}/.env")" == 600 && "$(perm "${ex_dir}/.env")" == 644 ]]; then
    pass "a secret-named file under a '!' line is not locked, beside a locked control"
else
    fail "the apply over a '!' line: rc=${LD_RC}, .env $(perm "${ex}/.env"), fixtures/.env $(perm "${ex_dir}/.env") (want 0, 600, 644)"
fi
mk_secret "${ex}/.env"
printf '.env*\n!fixtures\n' > "${TESTDIR}/patterns-relative"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-relative"
run_ld "${ex}" "${TESTDIR}/exempt-refused" --yes
if (( LD_RC == 1 )) && [[ "$(perm "${ex}/.env")" == 644 ]]; then
    pass "a file refused for a relative '!' line refuses the sweep (exit 1) and locks no path"
else
    fail "a relative '!' line: rc=${LD_RC}, .env $(perm "${ex}/.env") (want 1, 644)"
fi
assert_msg MSG-R2N8 "$(cat "${TESTDIR}/exempt-refused")" "the refusal names the '!' line under the library's code"
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"


# ── A project directory named like a secret ───────────────────────────────
# A registered project whose own name is secret-named is refused before the scan, under its code, with every mode as it
# was: the lock pass would otherwise seal the root itself. Two controls: the same tree under another name is locked,
# and the same project with a '!' line for its root passes and locks the secret inside.
named_tree() {  # <root> -- a project holding a secret file and a plain one
    mkdir -p "$1/src"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1" "$1/src"; chmod 0755 "$1" "$1/src"
    mk_secret "$1/.env"; mk_secret "$1/src/app.py"
}
modes_of() { stat -c '%n %U:%G %a' "$1" "$1/src" "$1/.env" "$1/src/app.py"; }
tokens_root="${TESTDIR}/tokens"; named_tree "${tokens_root}"
other_root="${TESTDIR}/plain-name"; named_tree "${other_root}"
mk_allowlist "@ ${tokens_root}" "@ ${other_root}"
before="$(modes_of "${tokens_root}")"
run_ld "${tokens_root}" "${TESTDIR}/tokens-out" --yes
if (( LD_RC == 1 )) && [[ "$(modes_of "${tokens_root}")" == "${before}" ]]; then
    pass "a project directory named like a secret is refused (exit 1) with every mode as it was"
else
    fail "a project named tokens: rc=${LD_RC}, modes now: $(modes_of "${tokens_root}" | tr '\n' '|') (want 1, ${before//$'\n'/|})"
fi
assert_msg MSG-X6F8 "$(cat "${TESTDIR}/tokens-out")" "the refusal names the secret-named project directory under its code"
if grep -qF "!${tokens_root}" "${TESTDIR}/tokens-out" && grep -qF 'rename the directory' "${TESTDIR}/tokens-out"; then
    pass "the refusal names both remedies: the '!' line for the directory and a rename"
else
    fail "the refusal does not name the '!' line for ${tokens_root} and a rename: $(tr '\n' '|' < "${TESTDIR}/tokens-out")"
fi
run_ld "${other_root}" "${TESTDIR}/plain-name-out" --yes
if (( LD_RC == 0 )) && [[ "$(perm "${other_root}")" == 755 && "$(perm "${other_root}/.env")" == 600 ]]; then
    pass "control: the same tree under another name is locked, its root left as it was"
else
    fail "control: rc=${LD_RC}, root $(perm "${other_root}"), .env $(perm "${other_root}/.env") (want 0, 755, 600)"
fi
printf 'tokens\n.env*\n!%s\n' "${tokens_root}" > "${TESTDIR}/patterns-root"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-root"
run_ld "${tokens_root}" "${TESTDIR}/tokens-exempt-out" --yes
if (( LD_RC == 0 )) && [[ "$(perm "${tokens_root}")" == 755 && "$(perm "${tokens_root}/.env")" == 644 ]]; then
    pass "control: a '!' line for the root passes the gate, and the paths under it are not locked"
else
    fail "a '!' line for the root: rc=${LD_RC}, root $(perm "${tokens_root}"), .env $(perm "${tokens_root}/.env") (want 0, 755, 644)"
fi
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"


# ── A secret-named directory inside a project, given as the target ───────────────────────────
# MSG-X6F8 is for a project's own directory. A secret-named directory under a project is locked as the project's
# lockdown locks it: the preview lists it and does not change a path, and the apply takes it from the sandbox group's
# reach to the operator's, the setgid bit and the ACL entries with it. Each path's owner, group, whole mode and ACL are
# read before and after, so a sibling that took a change fails the case.
section "ai-tools-lockdown: a secret-named directory inside a project is a target"
access_of() {  # <path>... : owner, group, whole mode and ACL of each path
    local path
    for path in "$@"; do stat -c '%n %U:%G %a' -- "${path}"; getfacl -cp -- "${path}"; done
}
# share_tree <root>: the tree as a claim leaves it, in the sandbox group with the setgid bit and the group's ACL
# entries.
share_tree() {
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "$1"
    find "$1" -type d -exec chmod 2770 {} +
    find "$1" -type f -exec chmod 0660 {} +
    setfacl -R -m "group:${SANDBOX_GROUP}:rwX" "$1"
    find "$1" -type d -exec setfacl -d -m "group:${SANDBOX_GROUP}:rwx" {} +
}
if ! command -v setfacl >/dev/null 2>&1; then
    skip_required "a secret-named directory inside a project" "setfacl is not installed"
else
    sub="${TESTDIR}/sub-project"
    mkdir -p "${sub}/secrets" "${sub}/src"
    : > "${sub}/secrets/.env"; : > "${sub}/secrets/notes.txt"; : > "${sub}/src/app.py"; : > "${sub}/src/.env"
    share_tree "${sub}"
    mk_allowlist "@ ${sub}"
    locked_paths=( "${sub}/secrets" "${sub}/secrets/.env" )
    kept_paths=( "${sub}" "${sub}/secrets/notes.txt" "${sub}/src" "${sub}/src/app.py" "${sub}/src/.env" )
    locked_before="$(access_of "${locked_paths[@]}")"; kept_before="$(access_of "${kept_paths[@]}")"
    probe_agent_access r "${sub}/secrets/.env"
    if [[ "${AGENT_ACCESS}" == granted && "$(stat -c '%G %a' -- "${sub}/secrets")" == "${SANDBOX_GROUP} 2770" ]]; then
        pass "control: the sandbox account reads the secret in that directory before the lockdown"
    else
        fail "control: the sandbox account's read is ${AGENT_ACCESS} (${AGENT_ACCESS_FAULT:-no fault}) before the lockdown -- the rows below prove nothing"
    fi
    run_ld / "${TESTDIR}/sub-dry" --dry-run -- "${sub}/secrets"
    if (( LD_RC == 0 )) && [[ "$(access_of "${locked_paths[@]}")" == "${locked_before}" && "$(access_of "${kept_paths[@]}")" == "${kept_before}" ]] \
            && grep -qxF "  [dir]  ${sub}/secrets" "${TESTDIR}/sub-dry" && grep -qxF "  [file] ${sub}/secrets/.env" "${TESTDIR}/sub-dry"; then
        pass "the preview over a secret-named directory inside a project lists it and changes no owner, mode or ACL"
    else
        fail "the preview over ${sub}/secrets: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/sub-dry")"
    fi
    run_ld / "${TESTDIR}/sub-apply" --yes -- "${sub}/secrets"
    if (( LD_RC == 0 )) && [[ "$(stat -c '%U:%G %a' -- "${locked_paths[@]}")" \
            == "${PROJECTS_USER}:${PROJECTS_GROUP} 700"$'\n'"${PROJECTS_USER}:${PROJECTS_GROUP} 600" ]] \
            && ! grep -q "group:${SANDBOX_GROUP}:" <<<"$(access_of "${locked_paths[@]}")"; then
        pass "the apply seals it at 0700 and the secret-named file in it at 0600, both the operator's, with no setgid bit and no entry of the sandbox group"
    else
        fail "the apply over ${sub}/secrets: rc=${LD_RC}, $(access_of "${locked_paths[@]}" | tr '\n' '|'): $(tr '\n' '|' < "${TESTDIR}/sub-apply")"
    fi
    probe_agent_access r "${sub}/secrets/.env"
    if [[ "${AGENT_ACCESS}" == denied ]]; then
        pass "the sandbox account does not read the secret after it"
    else
        fail "the sandbox account's read after the lockdown is ${AGENT_ACCESS} (${AGENT_ACCESS_FAULT:-no fault})"
    fi
    if [[ "$(access_of "${kept_paths[@]}")" == "${kept_before}" ]]; then
        pass "the project, a sibling with a secret of its own and an ordinary file in the target are as they were"
    else
        fail "a path the lockdown does not name changed: $(diff <(printf '%s\n' "${kept_before}") <(access_of "${kept_paths[@]}") | tr '\n' '|')"
    fi

    # A project registered inside another keeps the refusal, in a plain run and under `--gate`: its own line comes
    # after the line of the project that covers it, so a reading that stops at the first covering line would seal it.
    # A project whose line names it through a link is the same directory, read by its real path.
    nested="${sub}/tokens"
    mkdir -p "${nested}/src" "${TESTDIR}/linked/secrets"
    : > "${nested}/.env"; : > "${TESTDIR}/linked/secrets/.env"
    share_tree "${nested}"; share_tree "${TESTDIR}/linked"
    ln -s "${TESTDIR}/linked/secrets" "${TESTDIR}/linked-project"
    mk_allowlist "@ ${sub}" "  @ ${nested}" "@ ${TESTDIR}/linked-project"
    # refused_whole <label> <root> <arg>... : the run exits 1 under the refusal's code with every path under <root>
    # as it was.
    refused_whole() {
        local label="$1" root="$2" root_before; shift 2
        root_before="$(access_of "${root}" "${root}/.env")"
        run_ld / "${TESTDIR}/refused-out" "$@" -- "${root}"
        if (( LD_RC == 1 )) && [[ "$(access_of "${root}" "${root}/.env")" == "${root_before}" ]]; then
            pass "${label} exits 1 with no owner, mode or ACL changed"
        else
            fail "${label}: rc=${LD_RC}, $(access_of "${root}" "${root}/.env" | tr '\n' '|')"
        fi
        assert_msg MSG-X6F8 "$(cat "${TESTDIR}/refused-out")" "${label} is refused under the project directory's code"
    }
    refused_whole "a secret-named project registered after the project that contains it" "${nested}" --yes
    refused_whole "the same nested project under --gate" "${nested}" --gate --yes
    refused_whole "a secret-named project whose line names it through a link" "${TESTDIR}/linked/secrets" --yes

    # A project one operator registers inside another operator's. The owner is resolved from the disk: a directory
    # the sandbox account holds goes to the operator who owns its parent, whose registry does not name it, so a reading
    # of the resolved registry alone would seal one operator's project for the other. Both owners are driven over a copy
    # of the helper whose registry lookup names a fixture file per operator, since a second account's home
    # is not a fixture.
    shared="${TESTDIR}/shared"; inner="${shared}/secrets"
    mkdir -p "${inner}/src"; : > "${inner}/.env"; share_tree "${shared}"
    second_operator=nobody
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${shared}" > "${TESTDIR}/registry-first"
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${inner}" > "${TESTDIR}/registry-second"
    awk -v first="${TESTDIR}/registry-first" -v second="${TESTDIR}/registry-second" '{ print }
        /^source "\$\{OPERATOR_LIB\}"/ {
            print "ai_tools_operator__get_allowlist_path() { if [[ \"$2\" == primary ]]; then printf %s \"" first "\"; else printf %s \"" second "\"; fi; }" }' \
        "${HELPER}" > "${TESTDIR}/lockdown-two-operators"
    printf 'OPERATORS="%s %s"\n' "${PROJECTS_USER}" "${second_operator}" > "${TESTDIR}/operator.conf"
    # run_two_operators <arg>... : that copy as root's helper runs, its status in LD_RC and its output in two-out.
    run_two_operators() {
        ( cd / && /usr/bin/bash -p "${TESTDIR}/lockdown-two-operators" "$@" ) < /dev/null > "${TESTDIR}/two-out" 2>&1 && LD_RC=0 || LD_RC=$?
    }
    for inner_owner in "${second_operator}" "${SANDBOX_USER}"; do
        chown -R "${inner_owner}:${SANDBOX_GROUP}" "${inner}"
        chmod 2770 "${inner}" "${inner}/src"
        inner_before="$(access_of "${inner}" "${inner}/.env")"
        for run_form in "--yes" "--gate --yes"; do
            read -ra run_args <<<"${run_form}"
            run_two_operators "${run_args[@]}" -- "${inner}"
            if (( LD_RC == 1 )) && grep -qxF MSG-X6F8 "${TESTDIR}/two-out" && [[ "$(access_of "${inner}" "${inner}/.env")" == "${inner_before}" ]]; then
                pass "another operator's secret-named project, held by ${inner_owner}, is refused under ${run_form} with no owner, mode or ACL changed"
            else
                fail "another operator's project held by ${inner_owner} under ${run_form}: rc=${LD_RC}, $(stat -c '%U:%G %a' "${inner}"): $(tr '\n' '|' < "${TESTDIR}/two-out" | cut -c1-300)"
            fi
        done
    done
    # The same lockdown started at the directory that holds the other operator's project, which no registry names:
    # the lock would close that directory to the operator whose project is in it.
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${inner}/src" > "${TESTDIR}/registry-second"
    : > "${inner}/src/.env"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${inner}"; chown -R "${second_operator}:${SANDBOX_GROUP}" "${inner}/src"
    chmod 2770 "${inner}" "${inner}/src"; chmod 0600 "${inner}/src/.env"
    inner_before="$(access_of "${inner}" "${inner}/.env" "${inner}/src" "${inner}/src/.env")"
    run_two_operators --yes -- "${inner}"
    if (( LD_RC == 1 )) && grep -qxF MSG-R8D5 "${TESTDIR}/two-out" && grep -qF "${inner}/src of the operator ${second_operator}, and locking it for ${PROJECTS_USER} would block that operator's access" "${TESTDIR}/two-out" \
            && grep -qF 'lock individual secret files outside that project by name: atr projects secrets lock <file>' "${TESTDIR}/two-out" \
            && [[ "$(access_of "${inner}" "${inner}/.env" "${inner}/src" "${inner}/src/.env")" == "${inner_before}" ]]; then
        pass "a secret-named directory holding another operator's project is refused naming both, with no owner, mode or ACL changed"
    else
        fail "a directory holding another operator's project: rc=${LD_RC}, $(stat -c '%U:%G %a' "${inner}" "${inner}/src/.env" | tr '\n' ' '): $(tr '\n' '|' < "${TESTDIR}/two-out" | cut -c1-300)"
    fi
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ ${TESTDIR}/linked" > "${TESTDIR}/registry-second"
    run_two_operators --yes -- "${inner}"
    if (( LD_RC == 0 )) && [[ "$(stat -c '%U %a' "${inner}")" == "${PROJECTS_USER} 700" ]]; then
        pass "control: the same directory, named by neither registry, is locked to the operator who holds the project"
    else
        fail "control: a directory neither registry names: rc=${LD_RC}, $(stat -c '%U:%G %a' "${inner}"): $(tr '\n' '|' < "${TESTDIR}/two-out" | cut -c1-300)"
    fi

    # A target the walk prunes: with a pattern that matches one of git's own directories, the run would find no path
    # and exit 0 over a directory it left open.
    mkdir -p "${sub}/.git/logs"; : > "${sub}/.git/logs/HEAD"; share_tree "${sub}/.git"
    mk_allowlist "@ ${sub}"
    printf 'logs\nsecrets\n' > "${TESTDIR}/patterns-logs"; export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-logs"
    logs_before="$(access_of "${sub}/.git/logs" "${sub}/.git/logs/HEAD")"
    run_ld / "${TESTDIR}/logs-out" --yes -- "${sub}/.git/logs"
    if (( LD_RC == 1 )) && [[ "$(access_of "${sub}/.git/logs" "${sub}/.git/logs/HEAD")" == "${logs_before}" ]]; then
        pass "a target among the .git directories the walk prunes exits 1, with no owner, mode or ACL changed"
    else
        fail "a target the walk prunes: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/logs-out")"
    fi
    assert_msg MSG-F3R7 "$(cat "${TESTDIR}/logs-out")" "that target is refused under a code of its own"
    if grep -qF 'lockdown skips .git/objects, .git/refs and .git/logs -- no path was locked or changed; check who can read this directory' "${TESTDIR}/logs-out"; then
        pass "the refusal says what the lockdown skips and what to check"
    else
        fail "the refusal of a pruned target: $(tr '\n' '|' < "${TESTDIR}/logs-out")"
    fi
    export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"
fi


# ── The apply, its question and `--gate`, byte for byte ────────────────────────────────────
# What the apply prints, the question it asks and what `--gate` prints are each compared whole with the expected text,
# with the exit status, so a line the dry run's preview adds does not reach them. The dry run's stdout is compared
# the same way, since the preview writes to stderr. One fixture holds an open match, a locked match, a hardlinked match
# the lock skips, an owner-only file in the sandbox group and one without residue; it is rebuilt for each run. The list
# follows the walk's order, read with the walk's own find over the same tree.
section "ai-tools-lockdown: the apply, its question and --gate print what they print"
# as_printed <text>: the text as the helper's sanitizer prints it, each byte outside 0x20-0x7E a `?`.
as_printed() { local LC_ALL=C; printf '%s' "${1//[^[:print:]]/?}"; }
# cmp_tree <dir> <hardlinked-name>: the fixture under <dir>, the hardlinked match's second name beside <dir>, outside
# every project.
cmp_tree() {
    rm -rf -- "$1" "$1.second-name"
    mkdir -p "$1"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"; chmod 0755 "$1"
    mk_secret "$1/.env"
    mk_secret "$1/id_rsa"; chmod 0600 "$1/id_rsa"
    mk_secret "$1/$2"; ln "$1/$2" "$1.second-name"
    : > "$1/notes.txt"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "$1/notes.txt"; chmod 0600 "$1/notes.txt"
    : > "$1/plain.txt"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1/plain.txt"; chmod 0600 "$1/plain.txt"
}
# walk_matches <dir> <name>...: the paths under <dir> whose basename is one of <name>, NUL-terminated, in the order
# the helper's find walks them.
walk_matches() {
    local dir="$1" path; shift
    while IFS= read -r -d '' path; do
        if is_listed "${path##*/}" "$@"; then printf '%s\0' "${path}"; fi
    done < <(find "${dir}" -xdev '(' -type f -o -type d ')' -print0)
}
# run_split <outfile> <errfile> <arg>...: the helper from / with no terminal, stdout and stderr apart. Sets LD_RC.
run_split() {
    local out="$1" err="$2"; shift 2
    ( cd / && setsid -w "${HELPER}" "$@" ) < /dev/null > "${out}" 2> "${err}" && LD_RC=0 || LD_RC=$?
}
# exit_is <label> <status>: pass when the last run exited <status>.
exit_is() { if (( LD_RC == $2 )); then pass "$1 exits $2"; else fail "$1 exited ${LD_RC}, want $2"; fi; }
# same_text <label> <file> <expected-file>: pass when <file> holds the bytes of <expected-file>.
same_text() {
    if cmp -s "$2" "$3"; then
        pass "$1"
    else
        fail "$1: $(diff "$3" "$2" | awk 'NR <= 14' | tr '\n' '|')"
    fi
}
# expected_list <dir> <path>...: the list the apply and the dry run open with.
expected_list() {
    local dir="$1" path; shift
    printf 'ai-tools-lockdown: %d secret-matching path(s) under %s:\n' "$#" "${dir}"
    for path in "$@"; do printf '  [file] %s\n' "$(as_printed "${path}")"; done
}
# expected_skip <path>: the warning the lock prints for a hardlinked match, the path as the sanitizer prints it.
expected_skip() { printf 'MSG-T5Y3\nai-tools-lockdown: warn: skip (hardlinked, nlink=2): %s\n' "$(as_printed "$1")"; }
# expected_unlocked <dir>: the refusal that ends a run leaving one match unlocked.
expected_unlocked() {
    printf 'MSG-T2J8\nai-tools-lockdown: error: secret-matching paths left unlocked under %s: 1, each on a %s line -- move, re-link or lock it by hand, then re-run\n' \
        "$1" "'not locked:'"
}
# expected_apply_err <dir> <hardlinked-path> <path>...: the apply's stderr under --yes.
expected_apply_err() {
    local dir="$1" hardlinked="$2" path; shift 2
    expected_list "${dir}" "$@"
    for path in "$@"; do
        if [[ "${path}" == "${hardlinked}" ]]; then
            expected_skip "${path}"
        else
            printf '  locked %s  ->  %s:%s 600\n' "$(as_printed "${path}")" "${PROJECTS_USER}" "${PROJECTS_GROUP}"
        fi
    done
    printf '  not locked: %s\n' "$(as_printed "${hardlinked}")"
    expected_unlocked "${dir}"
}
# expected_gate_err <dir> <hardlinked-path> <path>...: --gate's stderr with no terminal, each listed path relative.
expected_gate_err() {
    local dir="$1" hardlinked="$2" path; shift 2
    printf '  found %d secret-matching path(s):\n' "$#"
    for path in "$@"; do printf '  [file] %s\n' "$(as_printed "${path#"${dir}"/}")"; done
    printf '  best effort: only names matching the secret patterns are found --\n  lock any other secret yourself first\n'
    expected_skip "${hardlinked}"
    printf '  locked %d path(s): 0 director(ies) 700, %d file(s) 600, owner %s:%s\n' \
        "$(( $# - 1 ))" "$(( $# - 1 ))" "${PROJECTS_USER}" "${PROJECTS_GROUP}"
    printf '  not locked: %s\n' "$(as_printed "${hardlinked#"${dir}"/}")"
    printf 'ai-tools-lockdown: sealed 1 owner-only path(s) (sandbox group, setgid and ACL entries removed)\n'
    expected_unlocked "${dir}"
}

cmp_proj="$(realpath -m -- "${TESTDIR}/compare")"
mk_allowlist "@ ${cmp_proj}"
cmp_tree "${cmp_proj}" deploy.pem
mapfile -d '' -t cmp_paths < <(walk_matches "${cmp_proj}" .env id_rsa deploy.pem)
if (( ${#cmp_paths[@]} == 3 )); then
    pass "control: the fixture holds the three matches, in the walk's order: ${cmp_paths[*]##*/}"
else
    fail "control: the fixture holds ${#cmp_paths[@]} of the three matches -- the rows below prove nothing"
fi

run_split "${TESTDIR}/cmp-dry.out" "${TESTDIR}/cmp-dry.err" --dry-run -- "${cmp_proj}"
printf 'ai-tools-lockdown: 1 of 2 owner-only path(s) carry sandbox residue (listed above)\nai-tools-lockdown: dry-run: no changes made\n' \
    > "${TESTDIR}/cmp-want"
exit_is "the dry run over the fixture" 0
same_text "the dry run's stdout is its two closing lines alone" "${TESTDIR}/cmp-dry.out" "${TESTDIR}/cmp-want"

if command -v script >/dev/null 2>&1; then
    printf 'n\n' | ( cd / && script -qec "$(printf '%q ' "${HELPER}" -- "${cmp_proj}") > $(printf '%q' "${TESTDIR}/cmp-q.out") 2> $(printf '%q' "${TESTDIR}/cmp-q.err")" /dev/null ) \
        > "${TESTDIR}/cmp-q.tty" 2>&1 && LD_RC=0 || LD_RC=$?
    tty_text="$(tr -d '\r' < "${TESTDIR}/cmp-q.tty")"
    question="Set files 600 / dirs 700, chown ${PROJECTS_USER}:${PROJECTS_GROUP}, revoking ai-tools access? [y/N] (default: No): "
    if (( LD_RC == 6 )) && [[ "${tty_text}" == *"${question}"* && "$(perm "${cmp_proj}/.env")" == 644 ]]; then
        pass "the apply asks its question on the terminal, a declined one exits 6, and the tree is as it was"
    else
        fail "the apply's question: rc=${LD_RC} (want 6), .env $(perm "${cmp_proj}/.env"), terminal: ${tty_text}"
    fi
    expected_list "${cmp_proj}" "${cmp_paths[@]}" > "${TESTDIR}/cmp-want"
    same_text "the apply's list ahead of its question" "${TESTDIR}/cmp-q.err" "${TESTDIR}/cmp-want"
    printf 'ai-tools-lockdown: declined; no changes made\n' > "${TESTDIR}/cmp-want"
    same_text "the declined apply's stdout" "${TESTDIR}/cmp-q.out" "${TESTDIR}/cmp-want"
else
    skip "the apply's question" "script(1) is not installed"
fi

run_split "${TESTDIR}/cmp-apply.out" "${TESTDIR}/cmp-apply.err" --yes -- "${cmp_proj}"
exit_is "the apply over a hardlinked match" 1
expected_apply_err "${cmp_proj}" "${cmp_proj}/deploy.pem" "${cmp_paths[@]}" > "${TESTDIR}/cmp-want"
same_text "the apply's stderr: the list, a line for each lock, the skip, and the refusal" \
    "${TESTDIR}/cmp-apply.err" "${TESTDIR}/cmp-want"
printf 'ai-tools-lockdown: locked 2 path(s); skipped 1 (see warnings above)\nai-tools-lockdown: sealed 1 owner-only path(s) (sandbox group, setgid and ACL entries removed)\n' \
    > "${TESTDIR}/cmp-want"
same_text "the apply's stdout: the lock's count and the seal's" "${TESTDIR}/cmp-apply.out" "${TESTDIR}/cmp-want"

cmp_tree "${cmp_proj}" deploy.pem
mapfile -d '' -t cmp_paths < <(walk_matches "${cmp_proj}" .env id_rsa deploy.pem)
run_split "${TESTDIR}/cmp-gate.out" "${TESTDIR}/cmp-gate.err" --gate -- "${cmp_proj}"
exit_is "--gate over a hardlinked match" 1
if cmp -s "${TESTDIR}/cmp-gate.out" <(printf '%s\0' "${cmp_paths[@]}"); then
    pass "--gate's stdout is every match NUL-terminated, in the walk's order"
else
    fail "--gate's stdout: $(od -c "${TESTDIR}/cmp-gate.out" | awk 'NR <= 4' | tr '\n' '|')"
fi
expected_gate_err "${cmp_proj}" "${cmp_proj}/deploy.pem" "${cmp_paths[@]}" > "${TESTDIR}/cmp-want"
same_text "--gate's stderr: the relative list, the skip, the summary and the refusal" \
    "${TESTDIR}/cmp-gate.err" "${TESTDIR}/cmp-want"

# A hardlinked match whose name carries an escape sequence: each line naming it prints a `?` for every byte outside
# printable ASCII, the skip warning among them, while `--gate`'s stdout carries the name's own bytes.
escaped_name=$'deploy\e[31m.pem'
cmp_tree "${cmp_proj}" "${escaped_name}"
mapfile -d '' -t cmp_paths < <(walk_matches "${cmp_proj}" .env id_rsa "${escaped_name}")
run_split "${TESTDIR}/cmp-apply.out" "${TESTDIR}/cmp-apply.err" --yes -- "${cmp_proj}"
exit_is "the apply over a hardlinked match named with an escape sequence" 1
expected_apply_err "${cmp_proj}" "${cmp_proj}/${escaped_name}" "${cmp_paths[@]}" > "${TESTDIR}/cmp-want"
same_text "the apply's stderr names the escaped match through the sanitizer on every line" \
    "${TESTDIR}/cmp-apply.err" "${TESTDIR}/cmp-want"
cmp_tree "${cmp_proj}" "${escaped_name}"
mapfile -d '' -t cmp_paths < <(walk_matches "${cmp_proj}" .env id_rsa "${escaped_name}")
run_split "${TESTDIR}/cmp-gate.out" "${TESTDIR}/cmp-gate.err" --gate -- "${cmp_proj}"
exit_is "--gate over a hardlinked match named with an escape sequence" 1
expected_gate_err "${cmp_proj}" "${cmp_proj}/${escaped_name}" "${cmp_paths[@]}" > "${TESTDIR}/cmp-want"
same_text "--gate's stderr names the escaped match through the sanitizer on every line" \
    "${TESTDIR}/cmp-gate.err" "${TESTDIR}/cmp-want"
if cmp -s "${TESTDIR}/cmp-gate.out" <(printf '%s\0' "${cmp_paths[@]}"); then
    pass "--gate's stdout carries the escaped name's own bytes"
else
    fail "--gate's stdout over the escaped name: $(od -c "${TESTDIR}/cmp-gate.out" | awk 'NR <= 4' | tr '\n' '|')"
fi
# A lock that fails names the path through the sanitizer too. No fixture makes a root chown or chmod fail,
# so _safe_apply is read out of the installed helper as text and run with the lock stubbed to fail, the real sanitizer
# loaded.
failed_name="${TESTDIR}/failed"$'\e[31m.key'
: > "${failed_name}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${failed_name}"
# shellcheck disable=SC2034  # the extracted function reads the globals set here
failed_err="$(
    set -euo pipefail
    # shellcheck source=/dev/null
    source /usr/local/lib/ai-tools/safe-paths.lib.sh
    # shellcheck source=/dev/null
    source /usr/local/lib/ai-tools/log.lib.sh
    warn() { printf '%s\n' "$*"; }
    ai_tools_owner_only__lock_fd() { AI_TOOLS_OWNER_ONLY__LOCK_MODE=600; return 1; }
    OWNER="${PROJECTS_USER}:${PROJECTS_GROUP}"
    eval "${safe_apply_text}"
    _safe_apply "${failed_name}" 2>/dev/null || printf 'status %d\n' "$?"
)" || true
if [[ "${failed_err}" == "MSG-Y5H5 could not lock $(as_printed "${failed_name}") to ${PROJECTS_USER}:${PROJECTS_GROUP} 600"$'\n'"status 1" ]]; then
    pass "a lock that fails names the path through the sanitizer and returns 1"
else
    fail "a failed lock's warning: ${failed_err}"
fi


# ── The dry run marks a match already locked ─────────────────────────────────────────────────
# A match takes `(already locked)` where its mode grants neither group nor other bits and the operator owns it; one
# at that mode the sandbox account owns is the control for the owner half. A sentence after the list counts the marked
# lines, and is absent where no line is marked. A reading that does not return 0 marks its line `(not read)`
# and is not counted; the reader the dry run loads is required, and the apply does not load it.
section "ai-tools-lockdown: the dry run marks a match already locked"
# line_is <label> <file> <line>: pass when <file> holds <line> as a whole line.
line_is() {
    if grep -qxF -- "$3" "$2"; then pass "$1"; else fail "$1: $(tr '\n' '|' < "$2")"; fi
}
# no_text <label> <file> <text>: pass when no line of <file> holds <text>.
no_text() {
    if grep -qF -- "$3" "$2"; then fail "$1: $(tr '\n' '|' < "$2")"; else pass "$1"; fi
}
pv="$(realpath -m -- "${TESTDIR}/preview")"
pv_open="$(realpath -m -- "${TESTDIR}/preview-open")"
pv_locked="$(realpath -m -- "${TESTDIR}/preview-locked")"
mkdir -p "${pv}/secrets" "${pv_open}" "${pv_locked}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${pv}" "${pv}/secrets" "${pv_open}" "${pv_locked}"
chmod 0755 "${pv}" "${pv_open}" "${pv_locked}"; chmod 0700 "${pv}/secrets"
mk_secret "${pv}/.env"
mk_secret "${pv}/id_rsa"; chmod 0600 "${pv}/id_rsa"
mk_secret "${pv}/sandbox.key"; chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${pv}/sandbox.key"; chmod 0600 "${pv}/sandbox.key"
mk_secret "${pv}/deploy.pem"; ln "${pv}/deploy.pem" "${pv}.second-name"
mk_secret "${pv_open}/.env"
mk_secret "${pv_locked}/id_rsa"; chmod 0600 "${pv_locked}/id_rsa"
mk_allowlist "@ ${pv}" "@ ${pv_open}" "@ ${pv_locked}"
run_split "${TESTDIR}/pv.out" "${TESTDIR}/pv.err" --dry-run -- "${pv}"
exit_is "the dry run over a match in each state" 0
line_is "a file the operator holds at 600 is marked locked" "${TESTDIR}/pv.err" "  [file] ${pv}/id_rsa  (already locked)"
line_is "a directory the operator holds at 700 is marked locked" "${TESTDIR}/pv.err" "  [dir]  ${pv}/secrets  (already locked)"
line_is "an open match takes no mark" "${TESTDIR}/pv.err" "  [file] ${pv}/.env"
line_is "control for the owner half: a match the sandbox account holds at 600 takes no mark" \
    "${TESTDIR}/pv.err" "  [file] ${pv}/sandbox.key"
line_is "a hardlinked open match is listed without a mark" "${TESTDIR}/pv.err" "  [file] ${pv}/deploy.pem"
line_is "the sentence after the list counts the marked lines" \
    "${TESTDIR}/pv.err" "ai-tools-lockdown: 2 of 5 secret-matching path(s) are already locked"
run_split "${TESTDIR}/pv.out" "${TESTDIR}/pv.err" --dry-run -- "${pv_open}"
no_text "no sentence follows a list without a locked match" "${TESTDIR}/pv.err" "are already locked"
run_split "${TESTDIR}/pv.out" "${TESTDIR}/pv.err" --dry-run -- "${pv_locked}"
line_is "the sentence counts a list whose every match is locked" \
    "${TESTDIR}/pv.err" "ai-tools-lockdown: 1 of 1 secret-matching path(s) are already locked"

# The reading and the list read out of the installed helper as text, over one path the operator holds at 600,
# with the reader stubbed to write that path's readings and return <status>: a status other than 0 marks the line
# `(not read)` whatever the readings say, and the path is not counted as locked. Status 0 is the control.
drive_hit_report() {  # <status>
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/log.lib.sh
        ai_tools_log__info() { :; }
        stub_status="$1"
        ai_tools_records_base__read_subject_attributes() {
            printf -v "$2" file; printf -v "$3" '%s:%s' "${PROJECTS_USER}" "${PROJECTS_GROUP}"; printf -v "$4" 600
            return "${stub_status}"
        }
        # shellcheck disable=SC2034  # read by the helper's functions this subshell extracts
        hits=("${pv_locked}/id_rsa") target="${pv_locked}" scan_mode=" (dry-run)" DRY_RUN=true GATE=false
        declare -a _AI_TOOLS_LOCKDOWN__HIT_READ_STATUSES=() _AI_TOOLS_LOCKDOWN__HIT_TYPES=()
        declare -a _AI_TOOLS_LOCKDOWN__HIT_OWNERS=() _AI_TOOLS_LOCKDOWN__HIT_MODES=()
        eval "${hit_report_text}"
        _ai_tools_lockdown__read_hit_attributes
        _ai_tools_lockdown__report_hits 2>&1
    )
}
read_functions hit_report_text "${HELPER}" _ai_tools_lockdown__read_hit_attributes _ai_tools_lockdown__report_hits \
    || { finish; exit 1; }
report="$(drive_hit_report 0)" || true
if [[ "${report}" == *$'\n'"  [file] ${pv_locked}/id_rsa  (already locked)"$'\n'"ai-tools-lockdown: 1 of 1 secret-matching path(s) are already locked" ]]; then
    pass "control: a reading that returns 0 marks the extracted list's line locked and counts it"
else
    fail "control: the extracted list over a reading that returns 0: ${report} -- the rows below prove nothing"
fi
for status in 1 2 3; do
    report="$(drive_hit_report "${status}")" || true
    if [[ "${report}" == *$'\n'"  [file] ${pv_locked}/id_rsa  (not read)" && "${report}" != *"already locked"* ]]; then
        pass "a reading that returns ${status} marks the line (not read) and counts no path locked"
    else
        fail "a reading that returns ${status}: ${report}"
    fi
done

# A line's tag and its mark come from one reading: the path is read, then replaced by an entry of the other type
# before the list is rendered, through the installed reader and the two functions read out of the helper. A locked file
# replaced by an open directory stays `[file] … (already locked)`, and a locked directory replaced by an open file stays
# `[dir] … (already locked)`; the same file left in place is the control.
drive_swapped_report() {  # <path> <swap: none, to-directory or to-file>
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/records-base.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/log.lib.sh
        ai_tools_log__info() { :; }
        # shellcheck disable=SC2034  # read by the helper's functions this subshell extracts
        hits=("$1") target="${1%/*}" scan_mode=" (dry-run)" DRY_RUN=true GATE=false
        declare -a _AI_TOOLS_LOCKDOWN__HIT_READ_STATUSES=() _AI_TOOLS_LOCKDOWN__HIT_TYPES=()
        declare -a _AI_TOOLS_LOCKDOWN__HIT_OWNERS=() _AI_TOOLS_LOCKDOWN__HIT_MODES=()
        eval "${hit_report_text}"
        _ai_tools_lockdown__read_hit_attributes
        case "$2" in
            to-directory) rm -f -- "$1"; mkdir -m 0755 -- "$1" ;;
            to-file)      rmdir -- "$1"; : > "$1"; chmod 0644 -- "$1" ;;
        esac
        chown "${PROJECTS_USER}:${PROJECTS_GROUP}" -- "$1"
        _ai_tools_lockdown__report_hits 2>&1
    )
}
swap_file="${pv_locked}/swap.key" swap_dir="${pv_locked}/swap-secrets"
mk_secret "${swap_file}"; chmod 0600 "${swap_file}"
report="$(drive_swapped_report "${swap_file}" none)" || true
if [[ "${report}" == *$'\n'"  [file] ${swap_file}  (already locked)"$'\n'* ]]; then
    pass "control: a locked file left in place reads [file] (already locked)"
else
    fail "control: a locked file left in place: ${report} -- the rows below prove nothing"
fi
report="$(drive_swapped_report "${swap_file}" to-directory)" || true
if [[ "${report}" == *$'\n'"  [file] ${swap_file}  (already locked)"$'\n'* && -d "${swap_file}" ]]; then
    pass "a locked file replaced by an open directory after its reading keeps the reading's tag with its mark"
else
    fail "a locked file replaced by a directory: ${report}"
fi
mkdir -p "${swap_dir}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${swap_dir}"; chmod 0700 "${swap_dir}"
report="$(drive_swapped_report "${swap_dir}" to-file)" || true
if [[ "${report}" == *$'\n'"  [dir]  ${swap_dir}  (already locked)"$'\n'* && -f "${swap_dir}" ]]; then
    pass "a locked directory replaced by an open file after its reading keeps the reading's tag with its mark"
else
    fail "a locked directory replaced by a file: ${report}"
fi
rm -rf -- "${swap_file}" "${swap_dir}"

# A copy of the installed helper whose line naming the reader's library alone names another file: a library
# that does not load, and one that loads without the reader, refuse the dry run before its scan; the same copy naming
# the real library is the control, and the apply, which does not load it, locks as the installed helper does. The copies
# are written under umask 077 into a directory without a default ACL, since root runs them.
reader_copies="${TESTDIR}/reader-copies"
( umask 077 && mkdir "${reader_copies}" )
if ! clear_default_acl "${reader_copies}"; then
    fail "the reader copies: the default ACL of ${reader_copies} could not be cleared, so no copy is written there"
else
    : > "${reader_copies}/empty.lib.sh"
    # reader_copy <name> <library>: the installed helper with RECORDS_BASE_LIB naming <library>; fails unless the copy
    # names <library> there and every other line is the helper's.
    reader_copy() {
        ( umask 077 && sed "s|^readonly RECORDS_BASE_LIB=.*|readonly RECORDS_BASE_LIB=\"$2\"|" "${HELPER}" \
            > "${reader_copies}/$1" )
        grep -qxF "readonly RECORDS_BASE_LIB=\"$2\"" "${reader_copies}/$1" \
            && cmp -s <(grep -v '^readonly RECORDS_BASE_LIB=' "${HELPER}") \
                <(grep -v '^readonly RECORDS_BASE_LIB=' "${reader_copies}/$1")
    }
    # run_copy <name> <outfile> <arg>...: run a copy from / with no terminal. Sets LD_RC.
    run_copy() {
        local name="$1" out="$2"; shift 2
        ( cd / && setsid -w bash -p "${reader_copies}/${name}" "$@" ) < /dev/null > "${out}" 2>&1 && LD_RC=0 || LD_RC=$?
    }
    if reader_copy real /usr/local/lib/ai-tools/records-base.lib.sh \
            && reader_copy absent "${reader_copies}/absent.lib.sh" && reader_copy empty "${reader_copies}/empty.lib.sh"; then
        run_copy real "${TESTDIR}/copy.out" --dry-run -- "${pv_open}"
        if (( LD_RC == 0 )) && grep -qxF "  [file] ${pv_open}/.env" "${TESTDIR}/copy.out"; then
            pass "control: the copy naming the installed library runs the dry run"
        else
            fail "control: the copy naming the installed library: rc=${LD_RC}: $(tr '\n' '|' < "${TESTDIR}/copy.out")"
        fi
        for name in absent empty; do
            run_copy "${name}" "${TESTDIR}/copy.out" --dry-run -- "${pv_open}"
            if (( LD_RC == 1 )) && ! grep -qF 'secret-matching path(s)' "${TESTDIR}/copy.out"; then
                pass "a reader library that is ${name} refuses the dry run before its scan"
            else
                fail "a reader library that is ${name}: rc=${LD_RC} (want 1, no list): $(tr '\n' '|' < "${TESTDIR}/copy.out")"
            fi
            assert_msg MSG-B9F8 "$(cat "${TESTDIR}/copy.out")" "the refusal over a reader library that is ${name}"
        done
        run_copy absent "${TESTDIR}/copy.out" --yes -- "${pv_open}"
        if (( LD_RC == 0 )) && [[ "$(perm "${pv_open}/.env")" == 600 ]]; then
            pass "the apply does not load the reader: the copy naming an absent library locks the match"
        else
            fail "the apply over an absent reader library: rc=${LD_RC}, .env $(perm "${pv_open}/.env") (want 0, 600)"
        fi
    else
        fail "a reader copy does not name its library, or differs from the installed helper in another line, so no copy is run"
    fi
fi


# ── The dry run counts the secret-named paths each exemption exempts ──────────────────────────
# Each exemption of the set in force that exempts a secret-named path the walk reads is named, in the set's order,
# with the count of those paths: a glob and a path exemption, a path under a registry exclusion left out, a path two
# exemptions cover counted under the first, no block where no path is exempt, and the block ahead of the line a run
# without another path ends on.
section "ai-tools-lockdown: the dry run counts the secret-named paths each exemption exempts"
readonly SHIPPED_PATTERNS=/usr/share/ai-tools/secret-patterns
xb="$(realpath -m -- "${TESTDIR}/exempt-block")"
xc="$(realpath -m -- "${TESTDIR}/exempt-twice")"
xd="$(realpath -m -- "${TESTDIR}/exempt-only")"
mkdir -p "${xb}/web/node_modules/pkg" "${xb}/fixtures" "${xb}/vendor/node_modules/pkg" "${xc}/a/b" "${xd}/node_modules/pkg"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${xb}" "${xc}" "${xd}"
find "${xb}" "${xc}" "${xd}" -type d -exec chmod 0755 {} +
mk_secret "${xb}/.env"
mk_secret "${xb}/web/node_modules/pkg/.npmrc"; mk_secret "${xb}/web/node_modules/pkg/token"
mk_secret "${xb}/fixtures/.env"
mk_secret "${xb}/vendor/node_modules/pkg/.npmrc"
mk_secret "${xc}/.env"; mk_secret "${xc}/a/b/.env"
mk_secret "${xd}/node_modules/pkg/.npmrc"; : > "${xd}/index.html"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${xd}/index.html"
mk_allowlist "@ ${xb}" "! ${xb}/vendor" "@ ${xc}" "@ ${xd}" "@ ${pv}"
if [[ -r "${SHIPPED_PATTERNS}" ]]; then
    { cat "${SHIPPED_PATTERNS}"; printf '!%s\n' "${xb}/fixtures"; } > "${TESTDIR}/patterns-block"
    export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-block"
    run_split "${TESTDIR}/xb.out" "${TESTDIR}/xb.err" --dry-run -- "${xb}"
    export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"
    exit_is "the dry run over a glob and a path exemption" 0
    block="ai-tools-lockdown: 2 exemption(s) of the secret-patterns set in force exempt secret-named paths under ${xb}:"$'\n'
    block+="  !/*/node_modules  ->  2 secret-named path(s)"$'\n'"  !${xb}/fixtures  ->  1 secret-named path(s)"
    if [[ $'\n'"$(cat "${TESTDIR}/xb.err")"$'\n' == *$'\n'"${block}"$'\n'* ]]; then
        pass "the block names the glob and the path exemption in the set's order, the path under the registry's excluded line left out"
    else
        fail "the exemption block: $(tr '\n' '|' < "${TESTDIR}/xb.err")"
    fi
else
    skip "the exemption block over the shipped set" "${SHIPPED_PATTERNS} is not readable"
fi
printf '.env*\n!%s\n!%s\n' "${xc}/a" "${xc}/a/b" > "${TESTDIR}/patterns-twice"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-twice"
run_split "${TESTDIR}/xc.out" "${TESTDIR}/xc.err" --dry-run -- "${xc}"
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"
block="ai-tools-lockdown: 1 exemption(s) of the secret-patterns set in force exempt secret-named paths under ${xc}:"$'\n'
block+="  !${xc}/a  ->  1 secret-named path(s)"
if [[ $'\n'"$(cat "${TESTDIR}/xc.err")"$'\n' == *$'\n'"${block}"$'\n'* ]] && ! grep -qF -- "  !${xc}/a/b  ->" "${TESTDIR}/xc.err"; then
    pass "a path two exemptions cover is counted once, under the first, and the second is not named"
else
    fail "a path two exemptions cover: $(tr '\n' '|' < "${TESTDIR}/xc.err")"
fi
run_split "${TESTDIR}/pv.out" "${TESTDIR}/pv.err" --dry-run -- "${pv}"
no_text "no block where no secret-named path is exempt" "${TESTDIR}/pv.err" "exemption(s) of the secret-patterns set"
run_ld "${xd}" "${TESTDIR}/xd.out" --dry-run
printf '%s\n' "ai-tools-lockdown: 1 exemption(s) of the secret-patterns set in force exempt secret-named paths under ${xd}:" \
    "  !/*/node_modules  ->  1 secret-named path(s)" \
    "ai-tools-lockdown: no secret-matching paths, and no owner-only paths to seal, under ${xd}" > "${TESTDIR}/cmp-want"
exit_is "the dry run over an exempt path alone" 0
same_text "the block precedes the line a run without another path ends on" "${TESTDIR}/xd.out" "${TESTDIR}/cmp-want"


# ── The dry run lists every owner-only path, and marks an exempt one ────────────────────────
# A path of the seal scan's list that the pass leaves takes an `[owner-only]` line, and one with residue takes `[seal]`
# alone; a path under an owner-only directory is not listed. A secret-named path an exemption covers is marked with it
# on either line, whoever owns it, and the sentence that follows is printed once, and not at all where no line is
# marked. An owner-only project directory is named in a line of its own, and the secret-matching list over it reads
# as over the same tree with an open root.
section "ai-tools-lockdown: the dry run lists every owner-only path, and marks an exempt one"
oc="$(realpath -m -- "${TESTDIR}/owner-only")"
mkdir -p "${oc}/exempt" "${oc}/sealeddir"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${oc}" "${oc}/exempt" "${oc}/sealeddir"
chmod 0755 "${oc}" "${oc}/exempt"; chmod 0700 "${oc}/sealeddir"
owner_only_file() {  # <path> <owner:group>
    : > "$1"; chown "$2" "$1"; chmod 0600 "$1"
}
owner_only_file "${oc}/sealeddir/inner.txt" "${PROJECTS_USER}:${PROJECTS_GROUP}"
owner_only_file "${oc}/plain.txt" "${PROJECTS_USER}:${PROJECTS_GROUP}"
owner_only_file "${oc}/notes.txt" "${PROJECTS_USER}:${SANDBOX_GROUP}"
owner_only_file "${oc}/exempt/seal.env" "${PROJECTS_USER}:${SANDBOX_GROUP}"
owner_only_file "${oc}/exempt/own.env" "${PROJECTS_USER}:${PROJECTS_GROUP}"
owner_only_file "${oc}/exempt/root.env" root:root
closing="ai-tools-lockdown: a path marked exempt stays sealed; atr projects secrets unlock <path> opens one that passes its checks"
cl="$(realpath -m -- "${TESTDIR}/closed")"
cl_bare="$(realpath -m -- "${TESTDIR}/closed-bare")"
mkdir -p "${cl}/inner" "${cl_bare}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cl}" "${cl}/inner" "${cl_bare}"
chmod 0755 "${cl}"; chmod 0700 "${cl}/inner" "${cl_bare}"
mk_secret "${cl}/.env"
owner_only_file "${cl}/notes.txt" "${PROJECTS_USER}:${PROJECTS_GROUP}"
: > "${cl_bare}/README"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cl_bare}/README"
mk_allowlist "@ ${oc}" "@ ${cmp_proj}" "@ ${cl}" "@ ${cl_bare}"
printf '*.env\n!%s\n' "${oc}/exempt" > "${TESTDIR}/patterns-owner-only"
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-owner-only"
run_split "${TESTDIR}/oc.out" "${TESTDIR}/oc.err" --dry-run -- "${oc}"
export AI_TOOLS_SECRET_PATTERNS_FILE="${SHIPPED_SET_FILE}"
exit_is "the dry run over owner-only paths" 0
line_is "an owner-only path without residue takes an [owner-only] line" "${TESTDIR}/oc.err" "  [owner-only] ${oc}/plain.txt"
line_is "an owner-only path with residue takes a [seal] line" "${TESTDIR}/oc.err" "  [seal] ${oc}/notes.txt  ->  drop group"
no_text "a path with residue does not take an [owner-only] line as well" "${TESTDIR}/oc.err" "[owner-only] ${oc}/notes.txt"
line_is "an owner-only directory takes its line" "${TESTDIR}/oc.err" "  [owner-only] ${oc}/sealeddir"
no_text "a path under an owner-only directory is not listed" "${TESTDIR}/oc.err" "inner.txt"
line_is "an exempt path with residue is marked on its [seal] line" \
    "${TESTDIR}/oc.err" "  [seal] ${oc}/exempt/seal.env  ->  drop group  (exempt by !${oc}/exempt)"
line_is "an exempt path without residue is marked on its [owner-only] line" \
    "${TESTDIR}/oc.err" "  [owner-only] ${oc}/exempt/own.env  (exempt by !${oc}/exempt)"
line_is "an exempt path another account owns, which an unlock refuses, is marked too" \
    "${TESTDIR}/oc.err" "  [owner-only] ${oc}/exempt/root.env  (exempt by !${oc}/exempt)"
if [[ "$(grep -cxF -- "${closing}" "${TESTDIR}/oc.err")" == 1 ]]; then
    pass "the sentence on secrets unlock follows the marked lines once"
else
    fail "the sentence on secrets unlock: $(tr '\n' '|' < "${TESTDIR}/oc.err")"
fi
cmp_tree "${cmp_proj}" deploy.pem
run_split "${TESTDIR}/cmp-dry.out" "${TESTDIR}/cmp-dry.err" --dry-run -- "${cmp_proj}"
line_is "control: the fixture without an exemption lists its owner-only path" \
    "${TESTDIR}/cmp-dry.err" "  [owner-only] ${cmp_proj}/plain.txt"
no_text "no sentence on secrets unlock where no line is marked" "${TESTDIR}/cmp-dry.err" "${closing}"

# list_lines <file>: the secret-matching list's header and lines, from a dry run's stderr.
list_lines() { grep -E '^(ai-tools-lockdown: [0-9]+ secret-matching path\(s\) under |  \[(file|dir)\] )' "$1" || true; }
run_split "${TESTDIR}/cl.out" "${TESTDIR}/cl-open.err" --dry-run -- "${cl}"
if grep -qxF "  [owner-only] ${cl}/notes.txt" "${TESTDIR}/cl-open.err" \
        && ! grep -qF 'is itself owner-only' "${TESTDIR}/cl-open.err"; then
    pass "control: the tree under an open root lists its owner-only paths and does not name the root"
else
    fail "control: the tree under an open root: $(tr '\n' '|' < "${TESTDIR}/cl-open.err") -- the rows below prove nothing"
fi
chmod 0700 "${cl}"
run_split "${TESTDIR}/cl.out" "${TESTDIR}/cl.err" --dry-run -- "${cl}"
exit_is "the dry run over an owner-only project directory" 0
line_is "an owner-only project directory is named in a line of its own" \
    "${TESTDIR}/cl.err" "ai-tools-lockdown: ${cl} is itself owner-only, so the owner-only paths under it are not listed"
no_text "no [owner-only] line is printed under an owner-only project directory" "${TESTDIR}/cl.err" "[owner-only]"
if [[ -n "$(list_lines "${TESTDIR}/cl.err")" && "$(list_lines "${TESTDIR}/cl.err")" == "$(list_lines "${TESTDIR}/cl-open.err")" ]]; then
    pass "the secret-matching list over an owner-only root reads as over the open root"
else
    fail "the secret-matching list over an owner-only root: $(list_lines "${TESTDIR}/cl.err" | tr '\n' '|')"
fi
# The root line follows the seal scan's own match of the project directory, not a later read of its mode: the function
# read out of the helper prints the line where the scan matched the root and it is open now, and does not where the scan
# did not match it and it is owner-only now.
drive_root_line() {  # <root> <the scan matched it: true or false>
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/records-base.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/log.lib.sh
        # shellcheck disable=SC2034  # read by the helper's function this subshell extracts
        target="$1" _AI_TOOLS_LOCKDOWN__ROOT_SEALED="$2"
        eval "${root_line_text}"
        _ai_tools_lockdown__print_owner_only_root 2>&1
    )
}
read_functions root_line_text "${HELPER}" _ai_tools_lockdown__print_owner_only_root || { finish; exit 1; }
root_line="ai-tools-lockdown: ${cl} is itself owner-only, so the owner-only paths under it are not listed"
chmod 0755 "${cl}"
if [[ "$(drive_root_line "${cl}" true)" == "${root_line}" ]]; then
    pass "the root line prints where the seal scan matched the root, whatever its mode reads after"
else
    fail "the root line over a root the scan matched, open now: $(drive_root_line "${cl}" true)"
fi
chmod 0700 "${cl}"
if [[ -z "$(drive_root_line "${cl}" false)" ]]; then
    pass "the root line does not print where the seal scan did not match the root, whatever its mode reads after"
else
    fail "the root line over a root the scan did not match, owner-only now: $(drive_root_line "${cl}" false)"
fi
run_ld "${cl_bare}" "${TESTDIR}/cl-bare.out" --dry-run
printf '%s\n' "ai-tools-lockdown: ${cl_bare} is itself owner-only, so the owner-only paths under it are not listed" \
    "ai-tools-lockdown: no secret-matching paths, and no owner-only paths to seal, under ${cl_bare}" > "${TESTDIR}/cmp-want"
same_text "an owner-only project directory with no other path is named ahead of the line the run ends on" \
    "${TESTDIR}/cl-bare.out" "${TESTDIR}/cmp-want"

# ── A path listed after, or under, a name that ends in an incomplete character ────────────────────────────────────
# Under a UTF-8 locale a bare `read` takes the delimiter after an incomplete multibyte character into the name
# (shellcheck.rule.md, ref-section-c3u9). The lock scan loses the entry after such a name: a secret-named file is
# the only entry of a directory whose name ends in the byte 0xc3, so find lists the two one after the other. The seal
# scan lists owner-only paths alone, so there the owner-only directory carries the byte itself and is the listing's one
# record, which the read loses at the end of its input. The same fixtures under the C locale are the control.
section "ai-tools-lockdown: a path listed after a name ending in an incomplete character"
listing_byte="$(printf '\303')"
# drive_listing_rows <label> <locale>: a project for each scan, their rows named under <label>, each run under <locale>.
drive_listing_rows() {
    local label="$1" locale="$2" status
    local lock_tree="${TESTDIR}/listing-lock-$2" seal_tree="${TESTDIR}/listing-seal-$2"
    local secret="${lock_tree}/holds-${listing_byte}/.env" closed="${seal_tree}/closed-${listing_byte}"
    mkdir -p "${secret%/*}" "${closed}"; : > "${secret}"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${lock_tree}" "${seal_tree}"
    chmod 0755 "${lock_tree}" "${secret%/*}" "${seal_tree}"; chmod 0644 "${secret}"
    chgrp "${SANDBOX_GROUP}" "${closed}"; chmod 2700 "${closed}"
    mk_allowlist "@ ${lock_tree}" "@ ${seal_tree}"

    status=0; [[ "$(stat -c '%U:%G %a' "${secret}")" == "${PROJECTS_USER}:${PROJECTS_GROUP} 644" ]] || status=1
    report_row "${label}: fixture: the secret-named file starts at 644" "${status}" "$(stat -c '%U:%G %a' "${secret}")"
    LC_ALL="${locale}" run_gate "${lock_tree}"
    status=0; (( LD_RC == 0 )) && cmp -s "${TESTDIR}/gate.out" <(printf '%s\0' "${secret}") || status=1
    report_row "${label}: --gate exits 0 and its stdout is the secret-named path and a NUL" "${status}" \
        "exit ${LD_RC}, $(od -An -c "${TESTDIR}/gate.out" | tr -s ' \n' ' ')"
    status=0; [[ "$(stat -c '%U:%G %a' "${secret}")" == "${PROJECTS_USER}:${PROJECTS_GROUP} 600" ]] || status=1
    report_row "${label}: the secret-named file is locked at 600" "${status}" "$(stat -c '%U:%G %a' "${secret}")"

    status=0; [[ "$(stat -c '%U:%G %a' "${closed}")" == "${PROJECTS_USER}:${SANDBOX_GROUP} 2700" ]] || status=1
    report_row "${label}: fixture: the owner-only directory starts in the sandbox group with the setgid bit" "${status}" \
        "$(stat -c '%U:%G %a' "${closed}")"
    LC_ALL="${locale}" run_ld "${seal_tree}" "${TESTDIR}/listing-seal.out" --yes
    status=0
    (( LD_RC == 0 )) && [[ "$(stat -c '%U:%G %a' "${closed}")" == "${PROJECTS_USER}:${PROJECTS_GROUP} 700" ]] || status=1
    report_row "${label}: the owner-only directory loses the sandbox group and the setgid bit and stays at 700" "${status}" \
        "exit ${LD_RC}, $(stat -c '%U:%G %a' "${closed}")"
}
if select_utf8_locale utf8_locale "ai-tools-lockdown's listing rows"; then
    drive_listing_rows "listed under a UTF-8 locale" "${utf8_locale}"
    drive_listing_rows "control, listed under C" C
fi

finish
