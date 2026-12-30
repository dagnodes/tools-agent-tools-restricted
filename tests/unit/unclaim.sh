#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/unclaim.sh
# Hermetic unit tests for the deployed ai-tools-unclaim helper: the filesystem hand-back it performs at project unclaim
# -- clear the agent ACL + default ACL, regroup to a target group, drop group write, and clear the setgid bit
# on directories -- plus the dedicated .git reversal pass, its owner guard, secret skip, and target-group validation.
# Installed helper against a /tmp testdir.
#
# A closing section covers the CLI-side decision that feeds this helper, ai-tools.sh's resolve_handback_group, because
# it has TWO results (the group, and the hint that no hand-back can run) and therefore returns both as globals in its
# caller's shell rather than on stdout. No part of that is visible from a `$(...)` capture -- which is how it regressed:
# the capture's subshell dropped the second result, and reading it back under `set -u` aborted every unclaim before it
# touched anything. So the assertion is made from a real caller.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-unclaim"
section "ai-tools-unclaim: filesystem hand-back + revocation (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-unclaim" "not installed at ${HELPER}"; finish; exit
elif ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    skip "ai-tools-unclaim" "setfacl/getfacl not available"; finish; exit
fi

mktestdir
# The shipped secret set classifies every case: the loader's file hook names a path that does not exist, so no case
# reads the projects user's own secret-patterns. A case that drives a file of its own sets the hook for that run.
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-secret-patterns"
proj="${TESTDIR}/proj"
mkdir -p "${proj}/d" "${proj}/.env" "${proj}/.git/objects" "${proj}/vendor"
# vendor is excluded by a '!' line carrying an end-of-line comment, which the shared allowlist grammar accepts: the walk
# must skip it exactly as it skips a plain '!' line.
mk_allowlist "@ ${proj}" "! ${proj}/vendor   # excluded"

if ! setfacl -m g:"${SANDBOX_GROUP}":rwX "${proj}" 2>/dev/null; then
    skip "ai-tools-unclaim" "filesystem does not support ACLs"; finish; exit
fi
setfacl -b "${proj}" 2>/dev/null || true

# Simulate the claimed state: setgid dir, group-rw file, 400 file, a secret, and the group-permission ACL claim applies.
: > "${proj}/f";  chmod 0660 "${proj}/f"
chmod 2770 "${proj}/d"                         # setgid dir, as claim leaves it
: > "${proj}/ro"; chmod 0400 "${proj}/ro"
: > "${proj}/gx"; chmod 0670 "${proj}/gx"      # data file the agent left group-executable
: > "${proj}/sh"; chmod 0770 "${proj}/sh"      # a genuine script (owner has execute)
: > "${proj}/.env/secret"
: > "${proj}/vendor/v"; chmod 0660 "${proj}/vendor/v"   # inside the commented excluded path
# .git as a `--with-git` claim leaves it: setgid dirs + group-rw object (the main walk skips .git, so only the dedicated
# reversal pass can revert these).
: > "${proj}/.git/objects/o"; chmod 0660 "${proj}/.git/objects/o"
chmod 2770 "${proj}/.git" "${proj}/.git/objects"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}"
setfacl -R -m "g:${SANDBOX_GROUP}:rwX,o::-" "${proj}"
find "${proj}" -type d -exec setfacl -d -m "g:${SANDBOX_GROUP}:rwX,o::-" {} +
foreign=false
if id nobody >/dev/null 2>&1; then
    : > "${proj}/foreign"; setfacl -m "g:${SANDBOX_GROUP}:rwX" "${proj}/foreign"
    chown nobody:nobody "${proj}/foreign"; foreign=true
fi

setsid "${HELPER}" "${proj}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || true

agentacl() { grep -qE "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }

# (A) 660 file -> 640, regrouped to the target, agent ACL cleared.
if [[ "$(perm "${proj}/f")" == 640 && "$(stat -c '%G' "${proj}/f")" == "${PROJECTS_GROUP}" ]] \
        && ! agentacl "${proj}/f"; then
    pass "660 file -> 640, regrouped to target, agent ACL cleared"
else
    fail "f is $(stat -c '%a' "${proj}/f") $(stat -c '%G' "${proj}/f") (want 640 ${PROJECTS_GROUP}, no agent ACL)"
fi

# (B) 770 setgid dir -> clean 750 (setgid cleared), regrouped, ACL + default ACL gone.
d_mode="$(stat -c '%a' "${proj}/d")"
if [[ "${d_mode}" == 750 && "$(stat -c '%G' "${proj}/d")" == "${PROJECTS_GROUP}" ]] \
        && ! grep -qE "^default:|^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "${proj}/d" 2>/dev/null)"; then
    pass "770 setgid dir -> clean 750 (setgid cleared), regrouped, ACL + default cleared"
else
    fail "d is ${d_mode} $(stat -c '%G' "${proj}/d") (want 750 ${PROJECTS_GROUP}, no setgid/ACL/default)"
fi

# (C) a 400 file stays 400.
if [[ "$(perm "${proj}/ro")" == 400 ]]; then pass "a 400 file stays 400 (group already has no write)"
else fail "ro is $(stat -c '%a' "${proj}/ro") (want 400)"; fi

# (C2) a data file that landed group-executable (the agent Write's stray exec bit, surfaced when `setfacl -b` promotes
# group::r-x into the mode) -> 640: execute stripped along with write.
if [[ "$(perm "${proj}/gx")" == 640 && "$(stat -c '%G' "${proj}/gx")" == "${PROJECTS_GROUP}" ]] \
        && ! agentacl "${proj}/gx"; then
    pass "group-executable data file -> 640 (stray execute stripped)"
else
    fail "gx is $(stat -c '%a' "${proj}/gx") $(stat -c '%G' "${proj}/gx") (want 640 ${PROJECTS_GROUP})"
fi

# (C3) a genuine script (owner rwx) keeps group r-x -- only group write is dropped (770 -> 750).
if [[ "$(perm "${proj}/sh")" == 750 && "$(stat -c '%G' "${proj}/sh")" == "${PROJECTS_GROUP}" ]] \
        && ! agentacl "${proj}/sh"; then
    pass "script (owner rwx) -> 750 (group r-x kept, write dropped)"
else
    fail "sh is $(stat -c '%a' "${proj}/sh") $(stat -c '%G' "${proj}/sh") (want 750 ${PROJECTS_GROUP})"
fi

# (D) a secret-named path is left untouched (keeps its agent ACL / not regrouped).
if agentacl "${proj}/.env/secret"; then pass "a secret-named path is left untouched"
else fail "a secret path was regrouped/cleared"; fi

# (D2) a subtree excluded by a '!' line carrying a comment is left untouched: the walk reads the line through the shared
# grammar, so the excluded path is skipped exactly as under a plain '!' line.
if agentacl "${proj}/vendor/v" && [[ "$(perm "${proj}/vendor/v")" == 660 ]]; then
    pass "a subtree excluded by a commented '!' line is left untouched (shared grammar)"
else fail "vendor/v was reverted despite its commented exclusion: $(stat -c '%a' "${proj}/vendor/v")"; fi

# (E) owner guard: a third-party-owned file is left untouched.
if ${foreign}; then
    if [[ "$(stat -c '%U' "${proj}/foreign")" == nobody ]] && agentacl "${proj}/foreign"; then
        pass "a third-party-owned file is left untouched (owner guard)"
    else
        fail "foreign-owned file was modified"
    fi
else
    skip "owner guard" "user 'nobody' not present"
fi

# (F) an unknown target group is rejected (helper exits non-zero, no path changed).
if ! "${HELPER}" "${proj}" "no_such_group_$$" < /dev/null > /dev/null 2>&1; then
    pass "an unknown target group is rejected"
else
    fail "accepted a nonexistent target group"
fi

# (G) .git is reverted by the dedicated pass (the main walk skips it): the object is regrouped + agent ACL cleared +
# group write dropped, and the .git dir setgid is cleared.
if [[ "$(stat -c '%G' "${proj}/.git/objects/o")" == "${PROJECTS_GROUP}" ]] \
        && ! agentacl "${proj}/.git/objects/o" \
        && [[ "$(perm "${proj}/.git")" == 750 && "$(stat -c '%G' "${proj}/.git")" == "${PROJECTS_GROUP}" ]] \
        && ! grep -qE "^default:|^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "${proj}/.git" 2>/dev/null)"; then
    pass ".git is reverted (regrouped, agent ACL cleared, dir setgid cleared)"
else
    fail ".git not fully reverted: objects/o group $(stat -c '%G' "${proj}/.git/objects/o"), .git $(stat -c '%a %G' "${proj}/.git")"
fi

# (H) a target NOT in allowed-projects is refused and left untouched: unclaim must never modify permissions outside
# the allowlist. The dummy allowlist lists only ${proj}, so a sibling tree is unlisted; (A) is the control the listed
# target is reverted.
unlisted="${TESTDIR}/unlisted"
mkdir -p "${unlisted}"
: > "${unlisted}/f"; chmod 0660 "${unlisted}/f"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${unlisted}"
setfacl -m "g:${SANDBOX_GROUP}:rwX" "${unlisted}/f" 2>/dev/null || true
unlisted_out="$("${HELPER}" "${unlisted}" "${PROJECTS_GROUP}" < /dev/null 2>&1 > /dev/null)" && unlisted_rc=0 \
    || unlisted_rc=$?
if [[ "$(stat -c '%G' "${unlisted}/f")" == "${SANDBOX_GROUP}" ]] && agentacl "${unlisted}/f"; then
    pass "a target outside allowed-projects is left untouched (allowlist backstop)"
else
    fail "unlisted target was modified: f is $(stat -c '%a %G' "${unlisted}/f") (want ${SANDBOX_GROUP} + agent ACL)"
fi
if (( unlisted_rc == 1 )) && grep -qx MSG-C7J6 <<<"${unlisted_out}"; then
    pass "a target outside allowed-projects is refused under MSG-C7J6 with exit 1"
else
    fail "the unlisted target (rc=${unlisted_rc}): $(_san "${unlisted_out}")"
fi
# The same under `--unlisted` for a target the caller's own '!' line covers: the exclusion is refused, not walked.
vendor_before="$(stat -c '%G %a' "${proj}/vendor/v")"
vendor_out="$(setsid "${HELPER}" "${proj}/vendor" "${PROJECTS_GROUP}" --unlisted < /dev/null 2>&1 > /dev/null)" \
    && vendor_rc=0 || vendor_rc=$?
if (( vendor_rc == 1 )) && grep -qx MSG-X3Z5 <<<"${vendor_out}" \
        && [[ "$(stat -c '%G %a' "${proj}/vendor/v")" == "${vendor_before}" ]]; then
    pass "--unlisted on an excluded path is refused under MSG-X3Z5 with exit 1, the tree as it was"
else
    fail "--unlisted on the excluded ${proj}/vendor (rc=${vendor_rc}): $(_san "${vendor_out}")"
fi

# ── `--unlisted`: the residue gate replaces the allowlist gate ─────────────────────────────
# The mode exists for a claimed project copied or moved out of the allowlist. What makes it safe on a mistyped path
# is not caution about which bits it writes -- those are identical to a listed unclaim -- but that it writes them
# ONLY to a path still carrying the ai-tools fingerprint. Every assertion here is a form of that one property.

# The mode resolves its owner from the invoking operator, so it needs one configured.
operator_conf="${AI_TOOLS_OPERATOR_CONF:-/etc/ai-tools/operator.conf}"
if [[ -r "${operator_conf}" ]] && grep -qE "^[[:space:]]*OPERATORS=.*\b${PROJECTS_USER}\b" "${operator_conf}"; then
    copy="${TESTDIR}/copy"
    mkdir -p "${copy}/sub" "${copy}/node_modules"
    # Residue: what a `cp -a` of a claimed tree carries out of the allowlist.
    : > "${copy}/res";  chmod 0660 "${copy}/res"
    : > "${copy}/owned"; chmod 0660 "${copy}/owned"
    chmod 2770 "${copy}/sub"
    : > "${copy}/node_modules/dep"; chmod 0660 "${copy}/node_modules/dep"
    # Not residue: a file of the operator's own that was never part of any claim. The whole point of the mode is
    # that this one is not touched.
    : > "${copy}/mine"; chmod 0664 "${copy}/mine"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${copy}"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${copy}/mine"
    chown "${SANDBOX_USER}:${PROJECTS_GROUP}" "${copy}/owned" 2>/dev/null || true

    setsid "${HELPER}" "${copy}" "${PROJECTS_GROUP}" --unlisted < /dev/null > /dev/null 2>&1 || true

    # (I) a residue path is reverted exactly as a listed unclaim reverts it.
    if [[ "$(perm "${copy}/res")" == 640 && "$(stat -c '%G' "${copy}/res")" == "${PROJECTS_GROUP}" ]]; then
        pass "--unlisted reverts a residue file (660 -> 640, regrouped)"
    else
        fail "--unlisted left res at $(stat -c '%a %G' "${copy}/res") (want 640 ${PROJECTS_GROUP})"
    fi

    # (J) THE property: a path with no ai-tools fingerprint is not touched at all. This is what makes running the mode
    # on the wrong directory a no-op rather than a mass permission edit.
    if [[ "$(perm "${copy}/mine")" == 664 ]]; then
        pass "--unlisted leaves a non-residue file byte-for-byte (residue gate)"
    else
        fail "--unlisted modified a non-residue file: mine is $(stat -c '%a' "${copy}/mine") (want 664)"
    fi

    # (K) a sandbox-OWNED inode is handed back to the operator: regrouping alone would leave the agent its access
    # through the user bits, and ai-tools-reclaim refuses an unlisted path.
    if id "${SANDBOX_USER}" >/dev/null 2>&1; then
        if [[ "$(stat -c '%U' "${copy}/owned")" == "${PROJECTS_USER}" ]]; then
            pass "--unlisted chowns a sandbox-owned file back to the operator"
        else
            fail "owned is still $(stat -c '%U' "${copy}/owned") (want ${PROJECTS_USER})"
        fi
    else
        skip "--unlisted chown" "sandbox account not present"
    fi

    # (L) the skip list still applies without `--full`, so residue in a heavy tree survives -- the reason the CLI
    # reports it and offers `--full` rather than silently under-reverting.
    if [[ "$(stat -c '%G' "${copy}/node_modules/dep")" == "${SANDBOX_GROUP}" ]]; then
        pass "--unlisted honors the skip list (node_modules residue left for --full)"
    else
        fail "node_modules was walked without --full"
    fi

    # (M) `--full` reaches it.
    setsid "${HELPER}" "${copy}" "${PROJECTS_GROUP}" --unlisted --full < /dev/null > /dev/null 2>&1 || true
    if [[ "$(stat -c '%G' "${copy}/node_modules/dep")" == "${PROJECTS_GROUP}" ]]; then
        pass "--unlisted --full reverts residue under a skip-listed directory"
    else
        fail "--full did not reach node_modules/dep"
    fi

    # (N) `--unlisted` is refused on a REGISTERED project: the caller picked the wrong mode, and running the narrower
    # per-path gate over a real project would silently under-revert it.
    if ! setsid "${HELPER}" "${proj}" "${PROJECTS_GROUP}" --unlisted < /dev/null > /dev/null 2>&1; then
        pass "--unlisted is refused on a registered project"
    else
        fail "--unlisted accepted a registered project"
    fi

    # (O) fails closed with no invoking operator: the identity that bounds the walk cannot be resolved, so no path is
    # touched. `env -u SUDO_UID` reproduces a direct root call.
    noop="${TESTDIR}/noop"
    mkdir -p "${noop}"; : > "${noop}/f"; chmod 0660 "${noop}/f"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${noop}"
    if ! env -u SUDO_UID setsid "${HELPER}" "${noop}" "${PROJECTS_GROUP}" --unlisted \
            < /dev/null > /dev/null 2>&1 \
            && [[ "$(stat -c '%G' "${noop}/f")" == "${SANDBOX_GROUP}" ]]; then
        pass "--unlisted fails closed with no invoking operator (nothing changed)"
    else
        fail "--unlisted acted without an invoking operator: f is $(stat -c '%a %G' "${noop}/f")"
    fi
else
    skip "--unlisted residue gate" "${PROJECTS_USER} is not a configured operator in ${operator_conf}"
fi

# ── Hardlink guard (both modes) ──────────────────────────────────────────────────────────
# chgrp and chmod act on the INODE, which a second name reaches from outside the tree, so a multiply-linked regular file
# is refused rather than changed through. Same boundary ai-tools-chown enforces; asserted here in the LISTED mode,
# where the tree is fully authorized and the guard is therefore the only thing standing between the walk and the outside
# name.
hl_proj="${TESTDIR}/hlproj"
mkdir -p "${hl_proj}"
outside="${TESTDIR}/outside-target"
: > "${outside}"; chmod 0660 "${outside}"
chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${outside}"
if ln "${outside}" "${hl_proj}/linked" 2>/dev/null; then
    : > "${hl_proj}/plain"; chmod 0660 "${hl_proj}/plain"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${hl_proj}"
    mk_allowlist "@ ${hl_proj}"
    setsid "${HELPER}" "${hl_proj}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || true
    if [[ "$(stat -c '%G' "${outside}")" == "${SANDBOX_GROUP}" && "$(perm "${outside}")" == 660 ]]; then
        pass "a hardlinked file is refused, so the outside name is unchanged"
    else
        fail "hardlink guard breached: outside target is now $(stat -c '%a %G' "${outside}")"
    fi
    if [[ "$(perm "${hl_proj}/plain")" == 640 ]]; then
        pass "the hardlink refusal is per-path (a singly-linked sibling still reverts)"
    else
        fail "plain is $(stat -c '%a' "${hl_proj}/plain") (want 640)"
    fi
else
    skip "hardlink guard" "could not create a hardlink in ${TESTDIR}"
fi

# ── CLI: the hand-back group decision (ai-tools.sh resolve_handback_group) ────────────────────
# Driven from a REAL caller: source the CLI (its sourced-guard skips the gates and dispatch), call the function, then
# read both results back the way cmd_project_unclaim does. Run as the projects user, since ai-tools refuses to be
# sourced as root or the sandbox account, and under setsid so the no-terminal path takes its default instead
# of prompting. `set -u` is on inside, so a result the function failed to publish to its caller is an abort here --
# exactly the failure being pinned, and one no stdout-capturing test can see. The secret patterns are loaded
# AFTER the operator is known (the resolved owner, or the invoking operator under `--unlisted`). The loader builds its
# path from PROJECTS_HOME, so a load ahead of that reads the built-in baseline and never the operator's own file --
# a regression the secret case (D) cannot see, since a fixture cannot write the operator's real ~/.config. Read
# as source order in the installed helper; an anchor no longer found FAILS.
known_line="$(grep -n -m1 -E '^readonly ALLOWLIST PROJECTS_UID' "${HELPER}" | cut -d: -f1 || true)"
load_line="$(grep -n -m1 -F 'ai_tools_secret_patterns__load' "${HELPER}" | cut -d: -f1 || true)"
if [[ -z "${known_line}" || -z "${load_line}" ]]; then
    fail "the operator binding or the secret-pattern load is no longer where this reads it (binding -> ${known_line:-none}, load -> ${load_line:-none})"
elif (( known_line < load_line )); then
    pass "the secret patterns are loaded after the operator is bound, so the operator's own file is read"
else
    fail "the secret patterns are loaded at line ${load_line}, ahead of the operator binding at ${known_line} -- the walk reads the baseline, never the operator's file"
fi

# A path the claim left for another account's masked entry is reverted like any other path the unclaim accepts: its ACL
# is cleared, the other account's entry with it, and it is regrouped to the target group without group write. One such
# file starts at 640 in the target group, and one at 760 in the sandbox group, its rwx entry held at rw- by the mask
# while its owner executes it, so the claim's mask of rwx would bring the entry's execute into effect and the claim
# leaves it; the regroup, the write removal and the cleared ACL each show on it, 760 to 740. The file beside them,
# carrying the claim's own entries, is the control.
section "ai-tools-unclaim: a path the claim left for another account's entry"
ul="${TESTDIR}/unclaim-left"
mkdir -p "${ul}"; : > "${ul}/left"; : > "${ul}/left-shared"; : > "${ul}/claimed"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ul}"
chmod 2770 "${ul}"; chmod 0640 "${ul}/left"; chmod 0660 "${ul}/claimed"; chmod 0760 "${ul}/left-shared"
chgrp "${SANDBOX_GROUP}" "${ul}" "${ul}/claimed" "${ul}/left-shared"
setfacl -n -m "u:65533:rw-,m::r--" "${ul}/left"
setfacl -n -m "u:65533:rwx,g::rw-,m::rw-" "${ul}/left-shared"
setfacl -m "g:${SANDBOX_GROUP}:rwX,o::-" "${ul}/claimed"
if command grep -q "^user:65533:rw-" <<<"$(getfacl -p -n "${ul}/left" 2>/dev/null)" \
        && [[ "$(stat -c '%a %G' "${ul}/left-shared")" == "760 ${SANDBOX_GROUP}" ]] \
        && command grep -qx "user:65533:rwx[[:space:]]*#effective:rw-" <<<"$(getfacl -p -n "${ul}/left-shared" 2>/dev/null)"; then
    pass "fixture: both left files hold uid 65533's masked entry, the second at 760 in the sandbox group"
else
    fail "fixture: the left files are not as the cases below need -- they are not evidence"
fi
mk_allowlist "@ ${ul}"
ul_rc=0; setsid "${HELPER}" "${ul}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || ul_rc=$?
if (( ul_rc == 0 )); then
    pass "the unclaim over the left files exits 0"
else
    fail "the unclaim over the left files exited ${ul_rc}"
fi
if [[ "$(getfacl -p -c -n "${ul}/left-shared" 2>/dev/null)" == $'user::rwx\ngroup::r--\nother::---' ]] \
        && [[ "$(stat -c '%a %G' "${ul}/left-shared")" == "740 ${PROJECTS_GROUP}" ]]; then
    pass "the shared left file is regrouped, loses group write, and holds the base ACL alone: 760 to 740"
else
    fail "the shared left file after the unclaim: $(stat -c '%a %G' "${ul}/left-shared") $(getfacl -p -c -n "${ul}/left-shared" 2>/dev/null | tr '\n' ' ')"
fi
if ! command grep -q "^user:65533:" <<<"$(getfacl -p -n "${ul}/left" 2>/dev/null)" \
        && [[ "$(stat -c '%a %G' "${ul}/left")" == "640 ${PROJECTS_GROUP}" ]]; then
    pass "the unclaim clears the left file's ACL, the other account's entry with it, and keeps it 640 in the target group"
else
    fail "the left file after the unclaim: $(stat -c '%a %G' "${ul}/left") $(getfacl -p -n "${ul}/left" 2>/dev/null | tr '\n' ' ')"
fi
if ! agentacl "${ul}/claimed" && [[ "$(stat -c '%a %G' "${ul}/claimed")" == "640 ${PROJECTS_GROUP}" ]]; then
    pass "control: the claimed file beside it is handed back as any path is"
else
    fail "control: the claimed file after the unclaim: $(stat -c '%a %G' "${ul}/claimed")"
fi

section "ai-tools.projects.unclaim: hand-back group resolution (unit)"
readonly CLI="/usr/local/bin/ai-tools"
if [[ ! -x "${CLI}" ]]; then
    skip "resolve_handback_group" "CLI not installed at ${CLI}"
elif ! command -v runuser >/dev/null 2>&1; then
    skip "resolve_handback_group" "runuser unavailable"
else
    # resolve_hb <group-opt> : echo "<group>|<hint>" as the caller sees them. It exits 99 where the CLI does not source
    # and 98 where it does not define the function -- the two partial-install states -- so every other non-zero is
    # the function failing to publish a result, which is the defect this section exists to catch.
    #
    # The inner shell copies its arguments aside and CLEARS the positionals before the source, the shape unit/sandbox.sh
    # and unit/cli-agent-set.sh take: the CLI reads its command off "$@" and then shifts that command's own tokens away,
    # so a probe leaving them in place has the CLI consume the group argument, and reading it back under `set -u` aborts
    # the inner shell on an unbound "$2" -- a non-zero this section would otherwise report as a partial install.
    resolve_hb() {
        # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell
        setsid runuser -u "${PROJECTS_USER}" -- bash -c '
            set -euo pipefail
            cli="$1"; group_opt="$2"; set --
            source "${cli}" >/dev/null 2>&1 || exit 99
            declare -F resolve_handback_group >/dev/null 2>&1 || exit 98
            resolve_handback_group "${group_opt}" >/dev/null 2>&1
            printf "%s|%s\n" "${HANDBACK_GROUP}" "${HANDBACK_HINT}"
        ' _ "${CLI}" "$1" < /dev/null 2>/dev/null
    }
    hb_rc=0; out="$(resolve_hb "${PROJECTS_GROUP}")" || hb_rc=$?
    if (( hb_rc == 99 || hb_rc == 98 )); then
        skip "resolve_handback_group" "CLI not sourceable or helper absent (partial install?)"
    elif (( hb_rc != 0 )); then
        fail "resolve_handback_group '${PROJECTS_GROUP}' aborted its caller (exit ${hb_rc}) -- no result reached it"
    else
        # `--group` names the group outright: it is published as-is, with no hint (the state is correct).
        if [[ "${out}" == "${PROJECTS_GROUP}|" ]]; then
            pass "an explicit --group reaches the caller as the hand-back group, with no hint"
        else
            fail "resolve_handback_group '${PROJECTS_GROUP}' -> '${out}', expected '${PROJECTS_GROUP}|'"
        fi
        # No `--group` and no terminal: both prompts take their defaults (hand back: yes; to the invoking user's group),
        # so the caller still gets a usable group and no hint.
        hb_rc=0; out="$(resolve_hb "")" || hb_rc=$?
        (( hb_rc == 0 )) || out="<caller aborted, exit ${hb_rc}>"
        if [[ "${out}" == "${PROJECTS_GROUP}|" ]]; then
            pass "with no --group and no terminal the defaults resolve to the invoker's own group"
        else
            fail "resolve_handback_group '' -> '${out}', expected '${PROJECTS_GROUP}|'"
        fi
    fi
fi

# A secret-patterns file that is present and cannot be read refuses the reversal before its first write (exit 1,
# under the library's code), where an absent file loads the baseline and reverses. Driven through the loader's file hook
# at a directory, the one unreadable state root meets on any host; the tree keeps its claimed group.
section "ai-tools-unclaim: an unreadable secret-patterns file refuses"
proj2="${TESTDIR}/proj2"
mkdir -p "${proj2}/sub"
mk_allowlist "@ ${proj2}"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${proj2}"
chmod 2770 "${proj2}" "${proj2}/sub"
mkdir -p "${TESTDIR}/patterns-dir"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir" setsid "${HELPER}" "${proj2}" "${PROJECTS_GROUP}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 1 )) && [[ "$(stat -c '%G' "${proj2}/sub")" == "${SANDBOX_GROUP}" ]]; then
    pass "an unreadable secret-patterns file refuses the reversal (exit 1) and leaves the tree claimed"
else
    fail "an unreadable secret-patterns file: rc=${rc}, sub is $(stat -c '%G' "${proj2}/sub") (want 1, ${SANDBOX_GROUP})"
fi
assert_msg MSG-S4T9 "${err}" "the refusal names the unreadable file under the library's code"

# A '!' line in the operator's secret-patterns exempts its path: a claimed secret-named directory under one is reverted
# with the rest of the tree, while the same name beside it keeps its claimed group, the control. A file refused
# for a '!' line refuses the reversal before the first write.
section "ai-tools-unclaim: a path a '!' line exempts is reverted"
ex="${TESTDIR}/exempt"
mkdir -p "${ex}/.env" "${ex}/fixtures/.env"
mk_allowlist "@ ${ex}"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${ex}"
find "${ex}" -type d -exec chmod 2770 {} +
printf '.env*\n!%s/fixtures\n' "${ex}" > "${TESTDIR}/patterns-exempt"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" setsid "${HELPER}" "${ex}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${ex}/fixtures/.env")" == "${PROJECTS_GROUP}" && "$(stat -c '%G' "${ex}/.env")" == "${SANDBOX_GROUP}" ]]; then
    pass "a secret-named directory under a '!' line is reverted, and the one beside it is left as it was"
else
    fail "the reversal over a '!' line: fixtures/.env is $(stat -c '%G' "${ex}/fixtures/.env"), .env is $(stat -c '%G' "${ex}/.env") (want ${PROJECTS_GROUP}, ${SANDBOX_GROUP})"
fi
ex2="${TESTDIR}/exempt-refused"; mkdir -p "${ex2}/sub"
mk_allowlist "@ ${ex2}"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${ex2}"; chmod 2770 "${ex2}" "${ex2}/sub"
printf '.env*\n!fixtures\n' > "${TESTDIR}/patterns-relative"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-relative" setsid "${HELPER}" "${ex2}" "${PROJECTS_GROUP}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 1 )) && [[ "$(stat -c '%G' "${ex2}/sub")" == "${SANDBOX_GROUP}" ]]; then
    pass "a file refused for a relative '!' line refuses the reversal (exit 1) and leaves the tree claimed"
else
    fail "a relative '!' line: rc=${rc}, sub is $(stat -c '%G' "${ex2}/sub") (want 1, ${SANDBOX_GROUP})"
fi
assert_msg MSG-R2N8 "${err}" "the refusal names the '!' line under the library's code"
mk_allowlist "@ ${proj2}"

# ── A pinned path whose ancestor is a symlink ────────────────────────────────
# The state ai_tools_safe_paths__is_pinned_fd_at_path refuses (safe-paths.lib.sh), driven through _safe_unclaim read
# out of the installed helper as text, since the walk never emits it. The directory outside keeps its group, mode
# and setgid bit; the same function on a real path is the control that it still reverts.
section "ai-tools-unclaim: a pinned path whose ancestor is a symlink"
pin_proj="${TESTDIR}/pin-proj"; pin_outside="${TESTDIR}/pin-outside"
mkdir -p "${pin_proj}/real" "${pin_outside}/inside"
ln -s "${pin_outside}" "${pin_proj}/link"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${pin_proj}" "${pin_outside}"
chmod 2770 "${pin_proj}" "${pin_proj}/real" "${pin_outside}" "${pin_outside}/inside"
read_functions safe_unclaim_text "${HELPER}" _safe_unclaim || { finish; exit 1; }
# drive_safe_unclaim <dir> : _safe_unclaim from the installed helper, in a subshell holding the globals it reads.
drive_safe_unclaim() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"
        TARGET_GROUP="${PROJECTS_GROUP}"; UNLISTED=false
        eval "${safe_unclaim_text}"
        _safe_unclaim "$1"
    )
}
rc=0; drive_safe_unclaim "${pin_proj}/real" || rc=$?
if (( rc == 0 )) && [[ "$(stat -c '%G' "${pin_proj}/real")" == "${PROJECTS_GROUP}" ]] \
        && [[ "$(perm "${pin_proj}/real")" == 750 ]]; then
    pass "control: the extracted function reverts a directory at its real path"
else
    fail "control: rc=${rc}, real is $(stat -c '%G %a' "${pin_proj}/real") -- the refusal below is not evidence"
fi
rc=0; drive_safe_unclaim "${pin_proj}/link/inside" || rc=$?
if (( rc != 0 )) && [[ "$(stat -c '%G %a' "${pin_outside}/inside")" == "${SANDBOX_GROUP} 2770" ]]; then
    pass "a directory reached through a symlinked ancestor is refused and left as it was"
else
    fail "symlinked ancestor: rc=${rc}, the directory outside is $(stat -c '%G %a' "${pin_outside}/inside") (want a refusal, ${SANDBOX_GROUP} 2770)"
fi

# ── A registry the grammar refuses: the target is left as it was ─────────────────────────
# The loader refuses a registry holding a line its grammar does not recognise, so the owner resolver does not cover any
# path and this helper acts on none; the same tree under the valid registry is the control that the case can act at all.
# The control runs second, so the refused run is read on the untouched tree.
ir="${TESTDIR}/invalid-registry"; mkdir -p "${ir}/sub"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ir}"
chmod 2770 "${ir}" "${ir}/sub"
setfacl -R -m "g:${SANDBOX_GROUP}:rwX,o::-" "${ir}"
mk_allowlist "@ ${ir}" "@ relative/entry"
setsid "${HELPER}" "${ir}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || true
if agentacl "${ir}/sub"; then
    pass "a registry holding a refused line: the claim's entries are left as they were"
else
    fail "a registry holding a refused line: the group entry on ${ir}/sub was removed"
fi
mk_allowlist "@ ${ir}"
setsid "${HELPER}" "${ir}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || true
if ! agentacl "${ir}/sub"; then
    pass "control: the same tree under the valid registry is unclaimed"
else
    fail "control: ${ir}/sub keeps the group entry -- the refusal above is not evidence"
fi

# ── The residue read over an ACL listing longer than a pipe ──────────────────────────────
# _is_residue, read out of the installed helper as text, searches getfacl's listing for the sandbox group's entry.
# `getfacl` is a shell function here that prints the entry and then more lines than a pipe holds, so a search that stops
# at its match while the listing is still being written returns 141 under pipefail, which the caller reads as no residue
# and leaves the entry on the inode (ref-section-d9x2). The same listing without the entry is the control.
section "ai-tools-unclaim: the residue read over a long ACL listing"
# drive_is_residue <entry> : _is_residue over a listing holding <entry>, for an inode neither owned by nor grouped
# to the sandbox account.
drive_is_residue() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"; SANDBOX_GID="$(id -g "${SANDBOX_USER}")"
        listed_entry="$1"
        getfacl() {
            local i
            printf '%s\n' 'user::rwx' "${listed_entry}"
            for (( i = 0; i < 30000; i++ )); do printf 'user:%d:r--\n' "$(( 100000 + i ))"; done
        }
        eval "${is_residue_text}"
        _is_residue 0 other-uid other-gid
    )
}
read_functions is_residue_text "${HELPER}" _is_residue || { finish; exit 1; }
rc=0; drive_is_residue "group:${SANDBOX_GROUP}:rwx" || rc=$?
if (( rc == 0 )); then
    pass "the sandbox group's entry ahead of a listing longer than a pipe reads as residue"
else
    fail "the sandbox group's entry ahead of a long listing: rc=${rc}, want 0 (141 is a search that stopped before the listing ended)"
fi
rc=0; drive_is_residue "group:${PROJECTS_GROUP}:rwx" || rc=$?
if (( rc == 1 )); then
    pass "control: the same listing without the entry does not"
else
    fail "control: a listing without the sandbox group's entry: rc=${rc}, want 1"
fi

# ── `--unlisted`: the label reset walks through the tree walker and reads each status ───────
# reset_unlisted_label is read out of the helper as text and run with the root's type and the walker both shell
# functions, over a path carrying a space: a root not at the project type is not walked; a walk that labelled every
# entry logs ok; one that left hardlinked paths warns under its code naming them, with the find that lists the tree's
# hardlinked files, the path quoted for a shell; any other exit warns under its code with the walker's line and the walk
# to re-run. No session reading gates it.
section "ai-tools-unclaim --unlisted: the label reset through the tree walker (unit)"
reset_text="$(extract_function "${HELPER}" reset_unlisted_label)"
unclaim_warn_text="$(extract_function "${HELPER}" warn)"
# The call alone is rewritten, so the re-run command the warning names keeps the walker's path.
# shellcheck disable=SC2016  # literal command substitutions, matched and expanded by the inner shell
walker_call='$(/usr/local/libexec/ai-tools/ai-tools-relabel-tree -- ' stub_call='$(fake_walker -- '
if [[ -z "${reset_text}" || -z "${unclaim_warn_text}" || "${reset_text}" != *"${walker_call}"* ]]; then
    fail "${HELPER} does not define reset_unlisted_label and warn in the form this file reads"
else
    reset_text="${reset_text//"${walker_call}"/"${stub_call}"}"
    moved="${TESTDIR}/moved tree"; moved_quoted="$(printf '%q' "${moved}")"
    # run_reset <root-type> <walk-status> <walker-stderr>: prints both streams and a LOG line per record the helper's
    #   log calls made; the recorder holds one line per walker call.
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    run_reset() {
        : > "${TESTDIR}/recorder"
        bash -c '
            set -euo pipefail
            eval "$1"; eval "$2"
            _warn_code=""
            root_type="$3" fake_status="$4" canonical="$5" fake_stderr="$6" recorder="$7"
            stat() { printf "system_u:object_r:%s:s0\n" "${root_type}"; }
            fake_walker() {
                printf "walk %s\n" "$*" >> "${recorder}"
                [[ "$1" == -- && "$2" == "${canonical}" ]] || return 99
                printf "%s" "${fake_stderr}" >&2; return "${fake_status}"
            }
            ai_tools_log__structured() { printf "LOG %s %s %s\n" "$1" "$2" "$3"; }
            ai_tools_log__coded() { printf "LOG %s %s %s %s\n" "$1" "$2" "$3" "$4"; }
            reset_unlisted_label
        ' _ "${unclaim_warn_text}" "${reset_text}" "$1" "$2" "${moved}" "$3" "${TESTDIR}/recorder" 2>&1 || true
    }
    out="$(run_reset user_home_t 0 "")"
    if [[ ! -s "${TESTDIR}/recorder" && -z "${out}" ]]; then
        pass "--unlisted: a root not at the project type is not walked"
    else
        fail "--unlisted: a root at another type: $(_san "${out}") / $(<"${TESTDIR}/recorder")"
    fi
    out="$(run_reset ai_tools_project_t 0 "")"
    if [[ "$(<"${TESTDIR}/recorder")" == "walk -- ${moved}" ]] && grep -qF "LOG info reset SELinux label under ${moved} (was ai_tools_project_t) AI_TOOLS_RESULT=ok" <<<"${out}" \
            && ! grep -q '^MSG-' <<<"${out}"; then
        pass "--unlisted: a walk that labelled every entry is logged ok, the tree walked once"
    else
        fail "--unlisted at status 0: $(_san "${out}") / $(<"${TESTDIR}/recorder")"
    fi
    out="$(run_reset ai_tools_project_t 4 "skipped hardlinked path ${moved}/x (link count 2, inode 7)"$'\nsummary hardlinks-left=1 failures=0\n')"
    assert_msg MSG-B7A8 "${out}" "--unlisted: a walk that left hardlinked paths warns under its code"
    if grep -qF "which keep ai_tools_project_t: skipped hardlinked path ${moved}/x (link count 2, inode 7); list the hardlinked files the tree holds now with: find ${moved_quoted} -xdev -type f -links +1" <<<"${out}" \
            && grep -qF 'AI_TOOLS_RESULT=partial' <<<"${out}" && ! grep -q 'summary hardlinks-left' <<<"${out}"; then
        pass "--unlisted: the warning names the paths left, the find over the quoted tree, and logs the reset partial"
    else
        fail "--unlisted at status 4: $(_san "${out}")"
    fi
    out="$(run_reset ai_tools_project_t 1 "ai-tools-relabel-tree: could not label ${moved}/y"$'\nsummary hardlinks-left=0 failures=1\n')"
    assert_msg MSG-T4S2 "${out}" "--unlisted: a walk that could not label an entry warns under its code"
    if grep -qF "could not reset the SELinux label under ${moved} -- ai-tools-relabel-tree: could not label ${moved}/y; run: sudo /usr/local/libexec/ai-tools/ai-tools-relabel-tree -- ${moved_quoted}" <<<"${out}" \
            && grep -qF 'AI_TOOLS_RESULT=failed' <<<"${out}"; then
        pass "--unlisted: the warning carries the walker's line and the quoted walk to re-run, and logs the reset failed"
    else
        fail "--unlisted at status 1: $(_san "${out}")"
    fi
    if ! grep -q 'read_live_session_state\|sessions.lib' <<<"${reset_text}"; then
        pass "--unlisted: no session reading gates the label reset"
    else
        fail "--unlisted: the label reset still reads the sessions"
    fi
fi

# ── A path listed after a name that ends in an incomplete character ───────────────────────────────────────────────
# Under a UTF-8 locale a bare `read` takes the delimiter after an incomplete multibyte character into the name,
# and the walk does not see the next entry (shellcheck.rule.md, ref-section-c3u9). A file and a directory, in the main
# walk and in the `.git` pass, are each the only entry of a parent whose name ends in the byte 0xc3, so find lists each
# right after that name. Each holds the claim's residue first and is reverted; the file beside the parents shows
# the walk ran, and the same tree under the C locale is the control.
section "ai-tools-unclaim: a path listed after a name ending in an incomplete character"
listing_byte="$(printf '\303')"
# drive_listing_rows <label> <locale>: one tree of its own, its rows named under <label>, the helper run under <locale>.
drive_listing_rows() {
    local label="$1" locale="$2" tree="${TESTDIR}/listing-$2" place path want rc=0 status
    local -a places=( "the file in the tree" "the directory in the tree" "the file under .git" "the directory under .git" )
    local -A path_of=(
        ["the file in the tree"]="${tree}/file-${listing_byte}/entry"
        ["the directory in the tree"]="${tree}/dir-${listing_byte}/entry"
        ["the file under .git"]="${tree}/.git/file-${listing_byte}/entry"
        ["the directory under .git"]="${tree}/.git/dir-${listing_byte}/entry" )
    for place in "${places[@]}"; do
        path="${path_of[${place}]}"; mkdir -p "${path%/*}"
        if [[ "${place}" == *directory* ]]; then mkdir "${path}"; else : > "${path}"; fi
    done
    : > "${tree}/plain"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${tree}"
    find "${tree}" -type d -exec chmod 2770 {} +; find "${tree}" -type f -exec chmod 0660 {} +
    setfacl -R -m "g:${SANDBOX_GROUP}:rwX,o::-" "${tree}"
    for place in "${places[@]}"; do
        path="${path_of[${place}]}"; want=660; [[ ! -d "${path}" ]] || want=2770
        status=0; [[ "$(stat -c '%G %a' "${path}")" == "${SANDBOX_GROUP} ${want}" ]] && agentacl "${path}" || status=1
        report_row "${label}: fixture: ${place} starts in the sandbox group at ${want} with its entry" "${status}" \
            "$(stat -c '%G %a' "${path}")"
    done
    mk_allowlist "@ ${tree}"
    # LANGUAGE would translate stat's type names whatever the locale, a case with rows of its own in this file.
    LC_ALL="${locale}" LANGUAGE="" setsid "${HELPER}" "${tree}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || rc=$?
    for place in "${places[@]}"; do
        path="${path_of[${place}]}"; want=640; [[ ! -d "${path}" ]] || want=750
        status=0; [[ "$(stat -c '%G %a' "${path}")" == "${PROJECTS_GROUP} ${want}" ]] && ! agentacl "${path}" || status=1
        report_row "${label}: ${place} is reverted to the target group at ${want} without the entry" "${status}" \
            "$(stat -c '%G %a' "${path}") $(getfacl -p -c -n "${path}" 2>/dev/null | tr '\n' ' ')"
    done
    status=0; (( rc == 0 )) && [[ "$(stat -c '%G %a' "${tree}/plain")" == "${PROJECTS_GROUP} 640" ]] || status=1
    report_row "${label}: the file beside the parents is reverted and the run exits 0" "${status}" \
        "exit ${rc}, $(stat -c '%G %a' "${tree}/plain")"
}
if select_utf8_locale utf8_locale "ai-tools-unclaim's listing rows"; then
    drive_listing_rows "listed under a UTF-8 locale" "${utf8_locale}"
    drive_listing_rows "control, listed under C" C
fi

# ── A caller whose locale translates stat's type names ───────────────────────────────────────────────────────────────
# The helper decides on the type name stat prints, so it reads the name in the C locale: read in the caller's,
# a translated name does not match an accepted type, and the run exits 0 with every path as the claim left it. The same
# copy with the whole run under the C locale is the control.
section "ai-tools-unclaim: a caller whose locale translates stat's type names"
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
# drive_translated_rows <label> <program> <env-argument...>: a claimed tree of its own, its rows named under <label>,
# <program> run through `env` with the arguments.
drive_translated_rows() {
    local label="$1" program="$2" tree rc=0 status path want kind; shift 2
    tree="${TESTDIR}/translated-${label%%[ ,]*}"
    mkdir -p "${tree}/sub"; : > "${tree}/file"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${tree}"
    chmod 2770 "${tree}" "${tree}/sub"; chmod 0660 "${tree}/file"
    setfacl -R -m "g:${SANDBOX_GROUP}:rwX,o::-" "${tree}"
    mk_allowlist "@ ${tree}"
    status=0; agentacl "${tree}/file" && agentacl "${tree}/sub" || status=1
    report_row "${label}: fixture: the file and the directory carry the claim's entry" "${status}"
    env "$@" setsid bash -p "${program}" "${tree}" "${PROJECTS_GROUP}" < /dev/null > /dev/null 2>&1 || rc=$?
    for path in "${tree}/file" "${tree}/sub"; do
        want=640 kind=file; [[ ! -d "${path}" ]] || { want=750; kind=directory; }
        status=0
        (( rc == 0 )) && [[ "$(stat -c '%G %a' "${path}")" == "${PROJECTS_GROUP} ${want}" ]] && ! agentacl "${path}" || status=1
        report_row "${label}: the ${kind} is reverted at ${want} without the entry" "${status}" \
            "exit ${rc}, $(stat -c '%G %a' "${path}")"
    done
}
make_translated_copy "${TESTDIR}/unclaim-translated"
stub_status=0; grep -qxF 'stat() {' "${TESTDIR}/unclaim-translated" || stub_status=1
report_row "fixture: the copy holds the translating stat" "${stub_status}" "no line of ${HELPER} reads: export PATH"
drive_translated_rows "translated type names" "${TESTDIR}/unclaim-translated" -u LC_ALL
drive_translated_rows "control, the run under C" "${TESTDIR}/unclaim-translated" LC_ALL=C
# The installed helper with the host's own stat, whose messages LANGUAGE translates under an English locale.
if select_translated_stat translated_locale translated_language "ai-tools-unclaim under LANGUAGE"; then
    drive_translated_rows "real stat under LANGUAGE" "${HELPER}" "LC_ALL=${translated_locale}" "LANGUAGE=${translated_language}"
fi

finish
