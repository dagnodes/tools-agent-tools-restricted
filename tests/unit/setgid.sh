#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/setgid.sh
# Hermetic unit tests for the deployed ai-tools-setgid helper: project setgid + group normalization, the secret-dir
# skip, the owner guard, and the directories it leaves where the claim's mask would bring another account's entry
# into effect, a start inside one among them, and the directories its reader lets it pass over, each reader failure
# beside the walk without one. Installed helper against a /tmp testdir with a dummy allowlist; no path outside
# the testdir is touched.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-setgid"
section "ai-tools-setgid: project setgid normalization (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-setgid" "not installed at ${HELPER}"; finish; exit
fi

mktestdir
# The shipped secret set classifies every case: the loader's file hook names a path that does not exist, so no case
# reads the projects user's own secret-patterns. A case that drives a file of its own sets the hook for that run.
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-secret-patterns"
proj="${TESTDIR}/proj"
mkdir -p "${proj}/sub" "${proj}/.env/inside"
mk_allowlist "@ ${proj}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}"   # legitimate owner (else guard skips)
chmod -R 0770 "${proj}"                                    # start non-setgid, projects group
foreign=false
if id nobody >/dev/null 2>&1; then
    mkdir -p "${proj}/foreign"; chown nobody:nobody "${proj}/foreign"; foreign=true
fi

setsid "${HELPER}" "${proj}" < /dev/null > /dev/null 2>&1 || true

# (A) a dir under the allowed project is regrouped to the sandbox group + setgid.
sg_group="$(stat -c '%G' "${proj}/sub")"; sg_mode="$(stat -c '%a' "${proj}/sub")"
if [[ "${sg_group}" == "${SANDBOX_GROUP}" ]] && (( (8#${sg_mode} & 8#2000) != 0 )); then
    pass "a dir under an allowed project gets group ${SANDBOX_GROUP} + setgid"
else
    fail "sub is ${sg_group} ${sg_mode} (want group ${SANDBOX_GROUP}, setgid set)"
fi

# (A2) a secret-named dir and its subtree are never flipped to the sandbox group.
env_g="$(stat -c '%G' "${proj}/.env")"; envsub_g="$(stat -c '%G' "${proj}/.env/inside")"
if [[ "${env_g}" != "${SANDBOX_GROUP}" && "${envsub_g}" != "${SANDBOX_GROUP}" ]]; then
    pass "a secret-named dir (.env) and its subtree are left untouched"
else
    fail ".env exposed (.env=${env_g} .env/inside=${envsub_g})"
fi

# (A3) owner guard: a third-party-owned dir is not re-owned.
if ${foreign}; then
    if [[ "$(stat -c '%U:%G' "${proj}/foreign")" == "nobody:nobody" ]]; then
        pass "a third-party-owned dir is left untouched (owner guard)"
    else
        fail "foreign-owned dir re-owned to $(stat -c '%U:%G' "${proj}/foreign")"
    fi
else
    skip "owner guard" "user 'nobody' not present"
fi

# (A4) the owner-guard skip is REPORTED, not silent. This is the half that matters to the CLI: a walk
# that did not normalize any directory must read differently from one that had no work to do, or a claim over a tree
# owned by a third party closes with a clean check mark.
if ${foreign}; then
    guard_err="$(setsid "${HELPER}" "${proj}" < /dev/null 2>&1 >/dev/null || true)"
    # The code separates this report from the project-root one below, which reads alike.
    assert_msg MSG-B9V2 "${guard_err}" "a third-party-owned dir is reported on stderr"
else
    skip "owner-guard reporting" "user 'nobody' not present"
fi

# (B) a path NOT under any allowed project is left untouched (no setgid).
out="${TESTDIR}/outside"; mkdir -p "${out}/sub"; chmod -R 0770 "${out}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${out}"
setsid "${HELPER}" "${out}" < /dev/null > /dev/null 2>&1 || true
if (( (8#$(stat -c '%a' "${out}/sub") & 8#2000) == 0 )); then
    pass "a non-allowlisted path is left untouched"
else
    fail "non-allowlisted ${out}/sub gained setgid"
fi

# ── Owner-only (sealed) paths ────────────────────────────────────────────────
# A second project, so the earlier cases keep their fixture. These are what make `chmod 700` a boundary rather
# than a mask: the pass must not pull a sealed dir into the agent's group, and must strip the residue such a dir carries
# from having been created inside a claimed tree.
p2="${TESTDIR}/proj2"
mkdir -p "${p2}/plain" "${p2}/sealed/inside" "${p2}/inherited"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${p2}"
chmod 0770 "${p2}" "${p2}/plain" "${p2}/sealed/inside"
chmod 0700 "${p2}/sealed"
# The inherited-then-sealed case: born group SANDBOX_GROUP + setgid + the project's ACL inside a claimed tree, then
# sealed by the operator. That residue is what a later chmod re-activates. Build it in that ORDER -- ACL first,
# the operator's chmod last. `setfacl -m` recalculates the mask, so seeding the ACL after the chmod would raise
# the group bits back to rwx and leave a 2770 dir that is not owner-only at all, testing the opposite of what this case
# is for.
chgrp "${SANDBOX_GROUP}" "${p2}/inherited"
have_acl=false
if command -v setfacl >/dev/null 2>&1 \
        && setfacl -m "group:${SANDBOX_GROUP}:rwX" "${p2}/inherited" 2>/dev/null; then
    setfacl -d -m "group:${SANDBOX_GROUP}:rwX" "${p2}/inherited" 2>/dev/null || true
    have_acl=true
fi
chmod 2700 "${p2}/inherited"
mk_allowlist "@ ${p2}"
setsid "${HELPER}" "${p2}" < /dev/null > /dev/null 2>&1 || true

# (C) a sealed dir is not normalized into the agent's group, and keeps its mode.
sg="$(stat -c '%G' "${p2}/sealed")"; sm="$(stat -c '%a' "${p2}/sealed")"
if [[ "${sg}" != "${SANDBOX_GROUP}" ]] && (( (8#${sm} & 8#2000) == 0 )); then
    pass "an owner-only dir is not regrouped to ${SANDBOX_GROUP} and gains no setgid"
else
    fail "sealed dir became group ${sg} mode ${sm}"
fi
if [[ "$(perm "${p2}/sealed")" == "700" ]]; then
    pass "an owner-only dir keeps its mode"
else
    fail "sealed dir mode is now $(perm "${p2}/sealed")"
fi

# (C2) a sealed dir takes its subtree with it -- no path under it is normalized either.
if [[ "$(stat -c '%G' "${p2}/sealed/inside")" != "${SANDBOX_GROUP}" ]]; then
    pass "the subtree of a sealed dir is skipped with it"
else
    fail "a dir under a sealed dir was pulled into ${SANDBOX_GROUP}"
fi

# (C3) the seal is not a blanket opt-out: an ordinary sibling is still normalized.
if [[ "$(stat -c '%G' "${p2}/plain")" == "${SANDBOX_GROUP}" ]]; then
    pass "an ordinary dir alongside a sealed one is still normalized"
else
    fail "an ordinary dir was not normalized ($(stat -c '%G' "${p2}/plain"))"
fi

# (D) the inherited-then-sealed dir has its residue stripped, without widening the mode.
im="$(stat -c '%a' "${p2}/inherited")"
if (( (8#${im} & 8#2000) == 0 )); then
    pass "a sealed dir's inherited setgid bit is cleared"
else
    fail "an inherited setgid bit survived on a sealed dir (${im})"
fi
if [[ "$(stat -c '%G' "${p2}/inherited")" != "${SANDBOX_GROUP}" ]]; then
    pass "a sealed dir's group owner is moved off ${SANDBOX_GROUP}"
else
    fail "a sealed dir is still group ${SANDBOX_GROUP}"
fi
if [[ "$(perm "${p2}/inherited")" == "700" ]]; then
    pass "stripping a sealed dir's residue does not widen its mode"
else
    fail "a sealed dir's mode widened to $(perm "${p2}/inherited")"
fi
if ${have_acl}; then
    if grep -q "^\(default:\)\?group:${SANDBOX_GROUP}:" <<<"$(getfacl -c -- "${p2}/inherited" 2>/dev/null)"; then
        fail "the inherited sandbox ACL entry survived on a sealed dir"
    else
        pass "the inherited sandbox ACL entries are removed from a sealed dir"
    fi
else
    skip "sealed dir ACL strip" "setfacl unavailable"
fi

# ── The project root itself owned by a third party ───────────────────────────
# (E) The case that decides whether a claim granted anything at all: every directory under an unreachable root inherits
# neither, so the agent cannot enter the tree. It gets its own wording rather than folding into the count, because "1
# directory skipped" reads as a detail while this is the whole outcome.
p3="${TESTDIR}/proj3"
mkdir -p "${p3}/sub"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${p3}"
chmod -R 0770 "${p3}"
mk_allowlist "@ ${p3}"
if id nobody >/dev/null 2>&1; then
    chown nobody:nobody "${p3}"
    root_err="$(setsid "${HELPER}" "${p3}" < /dev/null 2>&1 >/dev/null || true)"
    assert_msg MSG-V6Q7 "${root_err}" "a third-party-owned project root is reported as granting no access"
else
    skip "third-party project root" "user 'nobody' not present"
fi

# The secret patterns are loaded AFTER the owner resolve. The loader builds its path from PROJECTS_HOME, so a load ahead
# of the resolve reads the built-in baseline and never the operator's own file -- a regression the secret-dir case
# cannot see, since a fixture cannot write the operator's real ~/.config. Read as source order in the installed helper,
# as tests/unit/setfacl.sh does; an anchor no longer found FAILS.
resolve_line="$(grep -n -m1 -E '^ai_tools_operator__resolve_owner "' "${HELPER}" | cut -d: -f1 || true)"
load_line="$(grep -n -m1 -F 'ai_tools_secret_patterns__load' "${HELPER}" | cut -d: -f1 || true)"
if [[ -z "${resolve_line}" || -z "${load_line}" ]]; then
    fail "the owner resolve or the secret-pattern load is no longer where this reads it (resolve -> ${resolve_line:-none}, load -> ${load_line:-none})"
elif (( resolve_line < load_line )); then
    pass "the secret patterns are loaded after the owner resolve, so the operator's own file is read"
else
    fail "the secret patterns are loaded at line ${load_line}, ahead of the owner resolve at ${resolve_line} -- the walk reads the baseline, never the operator's file"
fi

# A secret-patterns file that is present and cannot be read refuses the walk before its first write (exit 3,
# under the library's code), where an absent file loads the baseline and walks. Driven through the loader's file hook
# at a directory, the one unreadable state root meets on any host; the tree is read back untouched.
proj2="${TESTDIR}/proj2"
mkdir -p "${proj2}/sub"
mk_allowlist "@ ${proj}" "@ ${proj2}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj2}"
chmod -R 0770 "${proj2}"
mkdir -p "${TESTDIR}/patterns-dir"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir" setsid "${HELPER}" "${proj2}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 3 )) && [[ "$(stat -c '%G' "${proj2}/sub")" == "${PROJECTS_GROUP}" ]]; then
    pass "an unreadable secret-patterns file refuses the walk (exit 3) and leaves the tree as it was"
else
    fail "an unreadable secret-patterns file: rc=${rc}, sub is $(stat -c '%G' "${proj2}/sub") (want 3, ${PROJECTS_GROUP})"
fi
assert_msg MSG-S4T9 "${err}" "the refusal names the unreadable file under the library's code"

# ── A pinned path whose ancestor is a symlink ────────────────────────────────
# The state ai_tools_safe_paths__is_pinned_fd_at_path refuses (safe-paths.lib.sh), driven through _safe_setgid read
# out of the installed helper as text: the walk never emits it, since find does not follow the symlink. The directory
# outside is left as it is; the same function on a real path is the control that it still normalizes.
section "ai-tools-setgid: a pinned path whose ancestor is a symlink"
pin_proj="${TESTDIR}/pin-proj"; pin_outside="${TESTDIR}/pin-outside"
mkdir -p "${pin_proj}/real" "${pin_outside}/inside"
ln -s "${pin_outside}" "${pin_proj}/link"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${pin_proj}" "${pin_outside}"
chmod 0750 "${pin_proj}" "${pin_proj}/real" "${pin_outside}" "${pin_outside}/inside"
read_functions safe_setgid_text "${HELPER}" _safe_setgid || { finish; exit 1; }
# drive_safe_setgid <dir> [unreadable-acl] : _safe_setgid from the installed helper, in a subshell holding the globals
# it reads; `unreadable-acl` makes getfacl a function that fails, since the helper's fixed PATH keeps a stub from it.
drive_safe_setgid() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/project-permissions.lib.sh
        ai_tools_log__structured() { :; }
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"; GROUP="${SANDBOX_GROUP}"
        _AI_TOOLS_SETGID__SANDBOX_GID="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)" _AI_TOOLS_SETGID__OPERATORS_GROUP_ID=""
        if [[ "${2:-}" == unreadable-acl ]]; then getfacl() { return 1; }; fi
        eval "${safe_setgid_text}"
        _safe_setgid "$1"
    )
}
rc=0; drive_safe_setgid "${pin_proj}/real" || rc=$?
if (( rc == 0 )) && [[ "$(stat -c '%G' "${pin_proj}/real")" == "${SANDBOX_GROUP}" ]] \
        && (( (8#$(stat -c '%a' "${pin_proj}/real") & 8#2000) != 0 )); then
    pass "control: the extracted function normalizes a directory at its real path"
else
    fail "control: rc=${rc}, real is $(stat -c '%G %a' "${pin_proj}/real") -- the refusal below is not evidence"
fi
rc=0; drive_safe_setgid "${pin_proj}/link/inside" || rc=$?
if (( rc != 0 )) && [[ "$(stat -c '%G' "${pin_outside}/inside")" == "${PROJECTS_GROUP}" ]] \
        && (( (8#$(stat -c '%a' "${pin_outside}/inside") & 8#2000) == 0 )); then
    pass "a directory reached through a symlinked ancestor is refused and left as it was"
else
    fail "symlinked ancestor: rc=${rc}, the directory outside is $(stat -c '%G %a' "${pin_outside}/inside") (want a refusal, ${PROJECTS_GROUP}, no setgid)"
fi

# An ACL that does not read leaves the directory as one the reading names: status 5, its group and mode as they
# were.
unread_dir="${TESTDIR}/pin-proj/unread"; mkdir -p "${unread_dir}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${unread_dir}"; chmod 0750 "${unread_dir}"
rc=0; drive_safe_setgid "${unread_dir}" unreadable-acl || rc=$?
if (( rc == 5 )) && [[ "$(stat -c '%G %a' "${unread_dir}")" == "${PROJECTS_GROUP} 750" ]]; then
    pass "a directory whose ACL does not read is left in its group without setgid, status 5"
else
    fail "a directory whose ACL does not read: rc=${rc}, $(stat -c '%G %a' "${unread_dir}") (want 5, ${PROJECTS_GROUP} 750)"
fi

# ── A directory whose ACL holds another account's masked entry ─────────────────────────────────────────────────────
# A directory holding an entry for uid or gid 65533 that the claim's mask would bring into effect is left
# out of the agent's group with its subtree, and so is one already in the sandbox group with the setgid bit, ahead
# of the return for a directory in order: the drifted directory under it keeps its group. Each keeps its mode, since
# the bits for other accounts are ai-tools-setfacl's. The directory beside them, without an entry, is normalized
# as the control.
section "ai-tools-setgid: a directory whose ACL holds another account's masked entry"
md="${TESTDIR}/masked-dirs"
mkdir -p "${md}/masked/inner" "${md}/settled/drifted" "${md}/control/inner"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${md}"
chmod 0750 "${md}" "${md}/masked" "${md}/masked/inner" "${md}/settled/drifted" "${md}/control" "${md}/control/inner"
setfacl -n -m "user:65533:rwx,mask::r-x" "${md}/masked"
chgrp "${SANDBOX_GROUP}" "${md}/settled"; chmod 2755 "${md}/settled"
setfacl -n -m "group:65533:rwx,mask::r-x" "${md}/settled"
md_before="$(stat -c '%G %a' "${md}/masked" "${md}/masked/inner" "${md}/settled" "${md}/settled/drifted" | tr '\n' ' ')"
mk_allowlist "@ ${md}"
md_err="$(setsid "${HELPER}" "${md}" < /dev/null 2>&1 >/dev/null || true)"
md_after="$(stat -c '%G %a' "${md}/masked" "${md}/masked/inner" "${md}/settled" "${md}/settled/drifted" | tr '\n' ' ')"
if [[ "${md_before}" == "${md_after}" ]]; then
    pass "the masked directory, the one under it, the settled masked directory and the drifted one under it are left: ${md_after}"
else
    fail "a left directory changed: ${md_before} -> ${md_after}"
fi
if [[ "$(stat -c '%G' "${md}/control/inner")" == "${SANDBOX_GROUP}" ]] \
        && (( (8#$(stat -c '%a' "${md}/control/inner") & 8#2000) != 0 )); then
    pass "control: the directory without an entry, and the one under it, are normalized"
else
    fail "control: ${md}/control/inner is $(stat -c '%G %a' "${md}/control/inner") -- the case above is not evidence"
fi
assert_msg MSG-R9N6 "${md_err}" "the directories left for another account's entry are reported"
if command grep -q "^ai-tools-setgid: skipped group and setgid changes on 2 directories" <<< "${md_err}"; then
    pass "the report counts the two directories the reading names"
else
    fail "the report does not count two directories: $(_san "${md_err}")"
fi

# A project root holding such an entry takes its whole tree out of the walk and exits 4, which the claim reports
# as the step not applied; the same root with the entry removed is walked and exits 0.
mdr="${TESTDIR}/masked-root-dir"
mkdir -p "${mdr}/inner"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${mdr}"; chmod 0750 "${mdr}" "${mdr}/inner"
setfacl -n -m "user:65533:rwx,mask::r-x" "${mdr}"
mk_allowlist "@ ${mdr}"
mdr_rc=0; setsid "${HELPER}" "${mdr}" < /dev/null > /dev/null 2>&1 || mdr_rc=$?
if (( mdr_rc == 4 )) && [[ "$(stat -c '%G' "${mdr}/inner")" == "${PROJECTS_GROUP}" ]]; then
    pass "a project root left for another account's entry exits 4, the directory under it left in its group"
else
    fail "a left project root: exit ${mdr_rc}, ${mdr}/inner is $(stat -c '%G %a' "${mdr}/inner")"
fi
setfacl -x "user:65533" "${mdr}"
mdr_rc=0; setsid "${HELPER}" "${mdr}" < /dev/null > /dev/null 2>&1 || mdr_rc=$?
if (( mdr_rc == 0 )) && [[ "$(stat -c '%G' "${mdr}/inner")" == "${SANDBOX_GROUP}" ]]; then
    pass "control: the same root without the entry is walked and exits 0"
else
    fail "control: the root without the entry exited ${mdr_rc}, ${mdr}/inner is $(stat -c '%G %a' "${mdr}/inner")"
fi

# ── The operators group's entry, outside and inside the clone area ─────────────────────────────────────────────────
# The walk passes over the operators group's entry on a path under the clone area alone
# (ai_tools_project_permissions__get_exempt_group_id): a directory holding it masked is left outside the area
# and normalized inside it, and a third account's masked entry inside the area is still left. Each fixture's entry is
# read back masked first.
section "ai-tools-setgid: the operators group's entry, outside and inside the clone area"
ops_area=/var/opt/ai-tools/sandbox-projects
if ! getent group ai-ops >/dev/null 2>&1; then
    skip "the operators group's entry" "no ai-ops group on this host"
elif [[ ! -d "${ops_area}" ]]; then
    skip "the operators group's entry" "no clone area at ${ops_area}"
else
    ops_outside="${TESTDIR}/ops-outside" ops_inside=""
    mkdir -p "${ops_outside}/ops"
    mk_fixture_dir ops_inside "${ops_area}" setgid-area
    mkdir -p "${ops_inside}/ops" "${ops_inside}/third"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ops_outside}" "${ops_inside}"
    chmod 0750 "${ops_outside}" "${ops_outside}/ops" "${ops_inside}" "${ops_inside}/ops" "${ops_inside}/third"
    setfacl -n -m "group:ai-ops:rwx,mask::r-x" "${ops_outside}/ops" "${ops_inside}/ops"
    setfacl -n -m "user:65533:rwx,mask::r-x" "${ops_inside}/third"
    ops_gid="$(getent group ai-ops | cut -d: -f3)"
    # ops_masked <path> <entry>: <entry>, numeric, holds rwx with r-x in effect.
    ops_masked() { command grep -qE "^$2:rwx[[:space:]]+#effective:r-x" <<<"$(getfacl -p -n -- "$1" 2>/dev/null)"; }
    ops_normalized() { [[ "$(stat -c '%G' "$1")" == "${SANDBOX_GROUP}" ]] && (( (8#$(stat -c '%a' "$1") & 8#2000) != 0 )); }
    if ops_masked "${ops_outside}/ops" "group:${ops_gid}" && ops_masked "${ops_inside}/ops" "group:${ops_gid}" \
            && ops_masked "${ops_inside}/third" user:65533; then
        pass "fixture: each directory holds its entry at rwx with r-x in effect"
        mk_allowlist "@ ${ops_outside}" "@ ${ops_inside}"
        setsid "${HELPER}" "${ops_outside}" < /dev/null > /dev/null 2>&1 || true
        setsid "${HELPER}" "${ops_inside}" < /dev/null > /dev/null 2>&1 || true
        if ! ops_normalized "${ops_outside}/ops" && [[ "$(stat -c '%G' "${ops_outside}/ops")" == "${PROJECTS_GROUP}" ]]; then
            pass "outside the clone area, a directory holding the operators group's masked entry is left"
        else
            fail "outside the clone area the directory was normalized: $(stat -c '%G %a' "${ops_outside}/ops")"
        fi
        if ops_normalized "${ops_inside}/ops"; then
            pass "inside the clone area, the directory whose masked entry is the operators group's is normalized"
        else
            fail "inside the clone area the operators group's directory was left: $(stat -c '%G %a' "${ops_inside}/ops")"
        fi
        if ! ops_normalized "${ops_inside}/third"; then
            pass "inside the clone area, a third account's masked entry still leaves the directory"
        else
            fail "inside the clone area the third account's directory was normalized: $(stat -c '%G %a' "${ops_inside}/third")"
        fi
    else
        fail "fixture: a directory does not hold its masked entry -- the cases are not evidence"
    fi
fi

# ── A registry the grammar refuses: the target is left as it was ─────────────────────────
# The loader refuses a registry holding a line its grammar does not recognise, so the owner resolver does not cover any
# path and this helper acts on none; the same tree under the valid registry is the control that the case can act at all.
# The control runs second, so the refused run is read on the untouched tree.
ir="${TESTDIR}/invalid-registry"; mkdir -p "${ir}/sub"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ir}"
chmod 0770 "${ir}" "${ir}/sub"
mk_allowlist "@ ${ir}" "@ relative/entry"
setsid "${HELPER}" "${ir}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${ir}/sub")" == "${PROJECTS_GROUP}" ]] && (( (8#$(stat -c '%a' "${ir}/sub") & 8#2000) == 0 )); then
    pass "a registry holding a refused line: no directory is regrouped"
else
    fail "a registry holding a refused line: ${ir}/sub is $(stat -c '%G %a' "${ir}/sub")"
fi
mk_allowlist "@ ${ir}"
setsid "${HELPER}" "${ir}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${ir}/sub")" == "${SANDBOX_GROUP}" ]]; then
    pass "control: the same tree under the valid registry is regrouped"
else
    fail "control: ${ir}/sub is $(stat -c '%G %a' "${ir}/sub") -- the refusal above is not evidence"
fi

# ── A start inside a directory the walk skips ────────────────────────────────────────────────
# The runtime half of the start refusal (ownership-and-hooks.rule.md, ref-section-y9z4); the boundary half, the verb
# through the live socket, is manual/verify-live-flows.sh section 2c. An ordinary start is the control.
section "ai-tools-setgid: a start inside a directory the walk skips is refused"
st="${TESTDIR}/start"
mkdir -p "${st}/.git/objects" "${st}/.env/inside/nested" "${st}/sealed/inside" "${st}/plain/inside"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${st}"
chmod -R 0750 "${st}"
chmod 0700 "${st}/sealed"
# A project nested inside the outer one's secret-named directory: the outer root's components still decide.
mk_allowlist "@ ${st}" "@ ${st}/.env/inside"
for start_rel in .git .git/objects .env .env/inside .env/inside/nested sealed sealed/inside; do
    start_before="$(stat -c '%G %a' "${st}/${start_rel}")"
    start_out="$(setsid "${HELPER}" "${st}/${start_rel}" < /dev/null 2>&1)" && start_rc=0 || start_rc=$?
    start_after="$(stat -c '%G %a' "${st}/${start_rel}")"
    if (( start_rc == 3 )) && grep -qx MSG-J8R9 <<<"${start_out}" && [[ "${start_before}" == "${start_after}" ]]; then
        pass "a start at ${start_rel} is refused under MSG-J8R9 with exit 3, left at ${start_after}"
    else
        fail "the start at ${start_rel} (rc=${start_rc}, ${start_before} -> ${start_after}): $(_san "${start_out}")"
    fi
done
setsid "${HELPER}" "${st}/plain" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${st}/plain/inside")" == "${SANDBOX_GROUP}" ]]; then
    pass "control: a start at an ordinary directory of the project is normalized"
else
    fail "control: ${st}/plain/inside is $(stat -c '%G' "${st}/plain/inside") -- the refusals above are not evidence"
fi
# A start inside a directory whose ACL holds another account's masked entry is refused with that reason,
# and no directory is normalized; the start at `plain` is the control.
mkdir -p "${st}/masked/inside"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${st}/masked"
chmod 0750 "${st}/masked" "${st}/masked/inside"
setfacl -n -m "user:65533:rwx,mask::r-x" "${st}/masked"
start_before="$(stat -c '%G %a' "${st}/masked/inside")"
start_out="$(setsid "${HELPER}" "${st}/masked/inside" < /dev/null 2>&1)" && start_rc=0 || start_rc=$?
start_after="$(stat -c '%G %a' "${st}/masked/inside")"
if (( start_rc == 3 )) && grep -qx MSG-J8R9 <<<"${start_out}" && [[ "${start_before}" == "${start_after}" ]] \
        && command grep -q "another account's ACL entry" <<< "${start_out}"; then
    pass "a start inside a directory holding another account's masked entry is refused under MSG-J8R9, naming why"
else
    fail "the start inside the masked directory (rc=${start_rc}, ${start_before} -> ${start_after}): $(_san "${start_out}")"
fi

# A '!' line for the secret-named directory decides the start as the walk from the root decides that directory: a start
# under it is taken and normalized, and so is the directory itself in the walk from the root. The start refusals of this
# section are the control, under the shipped set.
mk_allowlist "@ ${st}"
printf '.env*\n!%s/.env\n' "${st}" > "${TESTDIR}/patterns-exempt"
start_rc=0
start_out="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" setsid "${HELPER}" "${st}/.env/inside" < /dev/null 2>&1)" \
    || start_rc=$?
if (( start_rc == 0 )) && [[ "$(stat -c '%G' "${st}/.env/inside/nested")" == "${SANDBOX_GROUP}" ]]; then
    pass "a start under a directory a '!' line exempts is taken and normalized"
else
    fail "a start under an exempt directory (rc=${start_rc}, nested is $(stat -c '%G' "${st}/.env/inside/nested")): $(_san "${start_out}")"
fi
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" setsid "${HELPER}" "${st}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${st}/.env")" == "${SANDBOX_GROUP}" ]]; then
    pass "the walk from the root normalizes a secret-named directory a '!' line exempts"
else
    fail "the exempt directory ${st}/.env is $(stat -c '%G' "${st}/.env") after the walk from the root"
fi
printf '.env*\n!.env\n' > "${TESTDIR}/patterns-relative"
chgrp -R "${PROJECTS_GROUP}" "${st}/plain"; chmod -R g-s "${st}/plain"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-relative" setsid "${HELPER}" "${st}/plain" < /dev/null 2>&1 >/dev/null)" \
    || rc=$?
if (( rc == 3 )) && [[ "$(stat -c '%G' "${st}/plain/inside")" == "${PROJECTS_GROUP}" ]]; then
    pass "a file refused for a relative '!' line refuses the walk (exit 3) before the first change"
else
    fail "a relative '!' line: rc=${rc}, plain/inside is $(stat -c '%G' "${st}/plain/inside") (want 3, ${PROJECTS_GROUP})"
fi
assert_msg MSG-R2N8 "${err}" "the refusal names the '!' line under the library's code"

# ── The project's `.git` with the VCS skip list cleared ──────────────────────────────────
# `SKIP_VCS_DIRS=[]` takes `.git` off the skip list, and the walk still leaves the project's own `.git` in its group
# without setgid: sharing it is ai-tools-setfacl `--with-git`'s. A `.git` nested deeper is walked under the override,
# the control that the cleared list reached this walk, and the directory beside them is regrouped as the walk's own
# control.
section "ai-tools-setgid: the project's .git with SKIP_VCS_DIRS cleared"
vcs="${TESTDIR}/vcs-cleared"
mkdir -p "${vcs}/.git/objects" "${vcs}/src" "${vcs}/sub/.git"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${vcs}"
chmod 0750 "${vcs}" "${vcs}/.git" "${vcs}/.git/objects" "${vcs}/src" "${vcs}/sub" "${vcs}/sub/.git"
mk_allowlist "@ ${vcs}"
printf 'SKIP_VCS_DIRS=[]\n' >> "${TESTDIR}/operator.conf"
setsid "${HELPER}" "${vcs}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${vcs}/src")" == "${SANDBOX_GROUP}" && "$(stat -c '%G' "${vcs}/sub/.git")" == "${SANDBOX_GROUP}" ]]; then
    pass "control: the walk regroups the directory beside .git, and a nested .git under the cleared list"
else
    fail "control: src is $(stat -c '%G' "${vcs}/src"), sub/.git is $(stat -c '%G' "${vcs}/sub/.git") -- the case below is not evidence"
fi
gitdir_state="$(stat -c '%G %a' "${vcs}/.git") $(stat -c '%G %a' "${vcs}/.git/objects")"
if [[ "${gitdir_state}" == "${PROJECTS_GROUP} 750 ${PROJECTS_GROUP} 750" ]]; then
    pass "with SKIP_VCS_DIRS cleared, the project's .git keeps its group and does not take setgid"
else
    fail "the walk under a cleared VCS list reached the project's .git: ${gitdir_state}"
fi


# ── A walk that could not write a directory ──────────────────────────────────────────────────────────────────────
# A copy of the installed helper with stub functions inserted after its PATH line, which the fixed PATH does not reach:
# chgrp, chmod and setfacl log the call and fail on a directory whose name carries a marker -- the chmod also
# on a directory whose chgrp fails, so a write after the failed one would show -- stat removes a directory named
# `vanish` ahead of the pin and logs each read of a pinned descriptor, getfacl fails on a pinned directory by a marker,
# and find exits 1 after its listing, or prints a listing of the row's, where asked. `bash -p` runs the copy
# as the helper runs.
section "ai-tools-setgid: a walk that could not write a directory finishes, counts it once and exits 1"
cat > "${TESTDIR}/walk-stubs.sh" <<'STUBS'
# The target's last component, read through /proc/self/fd, so a marker names one directory and not those under it.
_walk_stub_target() {
    local last target; for last; do :; done
    target="$(readlink -- "${last}" 2>/dev/null)" || target="${last}"
    printf '%s' "${target##*/}"
}
chgrp() {
    local t; t="$(_walk_stub_target "$@")"; printf 'chgrp %s\n' "${t}" >> "${WALK_STUB_LOG}"
    [[ "${t}" != fail-chgrp* ]] || return 1
    command chgrp "$@"
}
chmod() {
    local t mode; t="$(_walk_stub_target "$@")"; mode="$1"; [[ "${mode}" != -- ]] || mode="$2"
    printf 'chmod %s %s\n' "${mode}" "${t}" >> "${WALK_STUB_LOG}"
    [[ "${t}" != fail-chgrp* && ( "${mode}" != g+s || "${t}" != fail-setgid* ) ]] || return 1
    command chmod "$@"
}
setfacl() {
    local t; t="$(_walk_stub_target "$@")"; printf 'setfacl %s %s %s\n' "$1" "$2" "${t}" >> "${WALK_STUB_LOG}"
    [[ "$2" != -x || "${t}" != fail-strip* ]] || return 1
    command setfacl "$@"
}
# Under WALK_STUB_TRANSLATE=1 stat prints the type names as a translated locale does, unless it runs under LC_ALL=C.
stat() {
    local a; for a; do [[ "${a}" != */vanish ]] || rm -rf -- "${a}"; done
    if [[ "$*" == */proc/self/fd/* ]]; then printf 'pin %s\n' "$(readlink -- "${a}")" >> "${WALK_STUB_LOG}"
    else printf 'stat %s\n' "${a}" >> "${WALK_STUB_LOG}"; fi
    if [[ "${WALK_STUB_TRANSLATE:-0}" == 1 && "${LC_ALL:-}" != C ]]; then
        command stat "$@" | sed -e 's/directory$/adresář/'
        return "${PIPESTATUS[0]}"
    fi
    command stat "$@"
}
# A pinned ACL read fails on a directory whose name carries the marker.
getfacl() {
    [[ "$*" != */proc/self/fd/* || "$(_walk_stub_target "$@")" != fail-getfacl* ]] || return 1
    command getfacl "$@"
}
# Where WALK_STUB_LISTING names a file, its NUL-terminated paths are the listing.
find() {
    if [[ -n "${WALK_STUB_LISTING:-}" && -e "${WALK_STUB_LISTING}" ]]; then cat -- "${WALK_STUB_LISTING}"; return; fi
    command find "$@"; local s=$?
    [[ "${WALK_STUB_FIND_FAILS:-0}" != 1 ]] || { printf "find: '/stub/unreadable': Permission denied\n" >&2; return 1; }
    return "${s}"
}
STUBS
awk -v stubs="$(cat "${TESTDIR}/walk-stubs.sh")" '{ print } /^export PATH$/ && !done { print stubs; done = 1 }' \
    "${HELPER}" > "${TESTDIR}/setgid-stubbed"
walk_log="${TESTDIR}/walk-stub.log"
# run_stubbed <name> <helper-args...>: the stubbed copy, its stderr in WALK_ERR, its status in WALK_RC.
run_stubbed() {
    local name="$1"; shift
    : > "${walk_log}"; WALK_RC=0
    WALK_STUB_LOG="${walk_log}" setsid bash -p "${WALK_COPY:-${TESTDIR}/setgid-stubbed}" "$@" < /dev/null > /dev/null \
        2> "${TESTDIR}/${name}.err" || WALK_RC=$?
    WALK_ERR="$(cat "${TESTDIR}/${name}.err")"
}
if ! command grep -q '^_walk_stub_target' "${TESTDIR}/setgid-stubbed"; then
    fail "the stubbed copy of ${HELPER} does not carry the stubs -- the cases below are not evidence"
fi
has_setgid_in_group() { [[ "$(stat -c '%G' "$1")" == "${SANDBOX_GROUP}" ]] && (( (8#$(stat -c '%a' "$1") & 02000) != 0 )); }
# The tree: two directories whose chgrp fails, one holding a directory, a directory whose chmod g+s fails after its
# chgrp took, an owner-only directory whose strip fails holding a directory, a directory removed at the pin, and a plain
# directory in the projects user's group.
wf="${TESTDIR}/walk-failures"
mkdir -p "${wf}/fail-chgrp-dir/inner" "${wf}/fail-chgrp-two" "${wf}/fail-setgid" "${wf}/fail-strip-sealed/inside" \
    "${wf}/vanish" "${wf}/plain"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wf}"
chgrp "${SANDBOX_GROUP}" "${wf}" "${wf}/fail-chgrp-dir/inner" "${wf}/fail-strip-sealed" "${wf}/fail-strip-sealed/inside"
chmod 0770 "${wf}" "${wf}/fail-chgrp-dir" "${wf}/fail-chgrp-dir/inner" "${wf}/fail-chgrp-two" "${wf}/fail-setgid" \
    "${wf}/fail-strip-sealed/inside" "${wf}/vanish" "${wf}/plain"
# A numeric chmod keeps a directory's setgid bit, so the bit is cleared by name: a directory inheriting it would read
# as normalized already.
find "${wf}" -mindepth 1 -type d -exec chmod g-s {} +
chmod 2770 "${wf}"
setfacl -m "d:g:${SANDBOX_GROUP}:rwx" "${wf}/fail-strip-sealed"; chmod 2700 "${wf}/fail-strip-sealed"
mk_allowlist "@ ${wf}"
run_stubbed walk-failures "${wf}"
assert_msg MSG-N4Y8 "${WALK_ERR}" "the directories the walk could not write are counted under their own code"
if (( WALK_RC == 1 )) && command grep -q "group or setgid changes failed on 4 directories" <<< "${WALK_ERR}"; then
    pass "a walk with failed writes finishes and exits 1, each failed directory counted once: 4 directories"
else
    fail "the walk with failed writes: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
if ! command grep -qE "^chmod g\+s fail-chgrp-(dir|two)$" "${walk_log}" \
        && command grep -qx "chgrp fail-chgrp-dir" "${walk_log}" && command grep -qx "chgrp fail-chgrp-two" "${walk_log}"; then
    pass "after a failed chgrp the directory takes no setgid bit"
else
    fail "a write followed the failed chgrp: $(_san "$(command grep fail-chgrp "${walk_log}")")"
fi
if command grep -qx "chmod g+s fail-setgid" "${walk_log}" \
        && [[ "$(stat -c '%G' "${wf}/fail-setgid")" == "${SANDBOX_GROUP}" ]] && ! has_setgid_in_group "${wf}/fail-setgid"; then
    pass "a chmod g+s that fails after its chgrp took leaves the directory regrouped without the bit, counted"
else
    fail "the directory whose chmod g+s failed: $(stat -c '%G %a' "${wf}/fail-setgid")"
fi
if has_setgid_in_group "${wf}/fail-chgrp-dir/inner" && has_setgid_in_group "${wf}/plain"; then
    pass "the walk goes on: the directory under the failed one and the plain directory are normalized"
else
    fail "the walk did not go on: inner $(stat -c '%G %a' "${wf}/fail-chgrp-dir/inner"), plain $(stat -c '%G %a' "${wf}/plain")"
fi
if ! command grep -qE " inside$" "${walk_log}" \
        && grep -qE "^default:group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "${wf}/fail-strip-sealed" 2>/dev/null)"; then
    pass "an owner-only directory whose strip failed keeps the default entry, is counted, and keeps its subtree out"
else
    fail "the sealed directory whose strip failed: $(getfacl -p "${wf}/fail-strip-sealed" 2>/dev/null | tr '\n' ' '), calls on inside: $(_san "$(command grep inside "${walk_log}")")"
fi
wv="${TESTDIR}/walk-vanish"
mkdir -p "${wv}/vanish" "${wv}/plain"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wv}"; chmod 0770 "${wv}" "${wv}/vanish" "${wv}/plain"
chmod g-s "${wv}/vanish" "${wv}/plain"
mk_allowlist "@ ${wv}"
run_stubbed walk-vanish "${wv}"
if (( WALK_RC == 0 )) && ! command grep -qx MSG-N4Y8 <<< "${WALK_ERR}" && has_setgid_in_group "${wv}/plain"; then
    pass "a walk whose only missing directory vanished at the pin exits 0 without a count"
else
    fail "a walk over a directory removed at the pin: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
status=0; [[ ! -e "${wv}/vanish" ]] && command grep -qx "stat ${wv}/vanish" "${walk_log}" || status=1
report_row "control: that directory was looked at and removed ahead of its pin" "${status}" "$(cat "${walk_log}")"
wl="${TESTDIR}/walk-listing"
mkdir -p "${wl}/plain"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wl}"; chmod 0770 "${wl}" "${wl}/plain"
chmod g-s "${wl}/plain"
mk_allowlist "@ ${wl}"
WALK_STUB_FIND_FAILS=1 run_stubbed walk-listing "${wl}"
assert_msg MSG-J5G5 "${WALK_ERR}" "a listing that did not complete is reported under its own code"
if (( WALK_RC == 1 )) && has_setgid_in_group "${wl}/plain" \
        && command grep -qF "find: '/stub/unreadable': Permission denied" <<< "${WALK_ERR}"; then
    pass "a listing that exits 1 after its directories: the directories it printed are normalized, find's error is shown, and the walk exits 1"
else
    fail "a listing that failed: rc=${WALK_RC}, plain $(stat -c '%G %a' "${wl}/plain")"
fi
run_stubbed walk-listing-control "${wl}"
if (( WALK_RC == 0 )) && ! command grep -qx MSG-J5G5 <<< "${WALK_ERR}"; then
    pass "control: the same tree with the listing that completes exits 0"
else
    fail "control: the stubbed copy over a listing that completes: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi

# A caller whose locale translates stat's type names: the helper reads the type in the C locale, so a plain directory is
# normalized and the walk exits 0. The same copy with the type read in the caller's locale is the control.
sed 's/LC_ALL=C stat -L -c/stat -L -c/' "${TESTDIR}/setgid-stubbed" > "${TESTDIR}/setgid-stubbed-unpinned"
wt="${TESTDIR}/walk-translated"
mkdir -p "${wt}/plain"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wt}"; chmod 0770 "${wt}" "${wt}/plain"
chmod g-s "${wt}" "${wt}/plain"
mk_allowlist "@ ${wt}"
if ! command grep -q 'LC_ALL=C stat -L -c' "${TESTDIR}/setgid-stubbed" \
        || command grep -q 'LC_ALL=C stat -L -c' "${TESTDIR}/setgid-stubbed-unpinned"; then
    fail "the copies for the translated locale do not differ in the type read -- the cases below are not evidence"
fi
WALK_STUB_TRANSLATE=1 run_stubbed walk-translated "${wt}"
if (( WALK_RC == 0 )) && has_setgid_in_group "${wt}/plain"; then
    pass "under a translated locale the walk normalizes a plain directory and exits 0"
else
    fail "under a translated locale: rc=${WALK_RC}, plain $(stat -c '%G %a' "${wt}/plain"), $(_san "${WALK_ERR}")"
fi
chgrp "${PROJECTS_GROUP}" "${wt}" "${wt}/plain"; chmod g-s "${wt}" "${wt}/plain"
WALK_COPY="${TESTDIR}/setgid-stubbed-unpinned" WALK_STUB_TRANSLATE=1 run_stubbed walk-translated-control "${wt}"
if (( WALK_RC == 1 )) && ! has_setgid_in_group "${wt}/plain"; then
    pass "control: with the type read in the caller's locale the same directory reads as a failed pin, exit 1"
else
    fail "control: the unpinned copy gave rc=${WALK_RC}, plain $(stat -c '%G %a' "${wt}/plain") -- the case above is not evidence"
fi

section "ai-tools-setgid: a root overlapping an operator's ai-tools configuration is refused"
# The projects user's real ~/.config, which holds ~/.config/ai-tools, read as root. The fixture registry does not list
# it, so a helper that did not refuse would exit 0 without acting; the first section's walk over a listed root is
# the control.
overlap_root="${PROJECTS_HOME}/.config"
if [[ -d "${overlap_root}/ai-tools" ]]; then
    overlap_before="$(stat -c '%U:%G %a' "${overlap_root}")|$(getfacl -p -c "${overlap_root}" 2>/dev/null)"
    overlap_out="$(setsid "${HELPER}" "${overlap_root}" < /dev/null 2>&1)" && overlap_rc=0 || overlap_rc=$?
    overlap_after="$(stat -c '%U:%G %a' "${overlap_root}")|$(getfacl -p -c "${overlap_root}" 2>/dev/null)"
    if (( overlap_rc == 3 )) && grep -qx MSG-U4F6 <<<"${overlap_out}" && [[ "${overlap_before}" == "${overlap_after}" ]]; then
        pass "a root holding the operator's ai-tools configuration is refused under MSG-U4F6 with exit 3, left as it was"
    else
        fail "the overlapping root (rc=${overlap_rc}): $(_san "${overlap_out}")"
    fi
else
    skip "the operator-configuration refusal" "${overlap_root}/ai-tools does not exist on this host"
fi

# ── A directory the walk leaves, listed after a name that ends in an incomplete character ─────────────────────────
# Under a UTF-8 locale a bare `read` takes the delimiter after an incomplete multibyte character into the name,
# and the walk does not see the next entry (shellcheck.rule.md, ref-section-c3u9). find lists a directory immediately
# ahead of its only entry, so each directory the walk leaves with its subtree is the only entry of a parent whose name
# ends in the byte 0xc3: a secret-named one, an owner-only one, and one holding another account's masked entry.
# The directory inside each is out of order and keeps its state. The directory beside the parents is normalized,
# which shows the walk ran, and the same tree under the C locale is the control.
section "ai-tools-setgid: a directory the walk leaves, listed after a name ending in an incomplete character"
listing_byte="$(printf '\303')"
# drive_listing_rows <label> <locale>: one tree of its own, its rows named under <label>, the helper run under <locale>.
drive_listing_rows() {
    local label="$1" locale="$2" tree="${TESTDIR}/listing-$2" kind inner rc=0 status
    local sealed="${tree}/sealed-${listing_byte}/closed" left="${tree}/left-${listing_byte}/shared"
    local -a kinds=( secret-named owner-only left )
    local -A inner_of=( [secret-named]="${tree}/secret-${listing_byte}/.env/inner" [owner-only]="${sealed}/inner"
                        [left]="${left}/inner" )
    mkdir -p "${inner_of[@]}" "${tree}/plain"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${tree}"
    find "${tree}" -type d -exec chmod g-s {} + -exec chmod 0750 {} +
    chmod 0700 "${sealed}"
    setfacl -n -m "user:65533:rwx,mask::r-x" "${left}"
    status=0
    [[ "$(stat -c '%a' "${sealed}")" == 700 ]] || status=1
    command grep -qE '^user:65533:rwx[[:space:]]+#effective:r-x' <<<"$(getfacl -p -n -- "${left}" 2>/dev/null)" || status=1
    for kind in "${kinds[@]}"; do
        [[ "$(stat -c '%G %a' "${inner_of[${kind}]}")" == "${PROJECTS_GROUP} 750" ]] || status=1
    done
    report_row "${label}: fixture: each inner directory starts in the operator's group at 750, under its left parent" \
        "${status}" "$(stat -c '%n %G %a' "${sealed}" "${left}" "${inner_of[@]}" | tr '\n' ' ')"
    mk_allowlist "@ ${tree}"
    LC_ALL="${locale}" setsid "${HELPER}" "${tree}" < /dev/null > /dev/null 2>&1 || rc=$?
    for kind in "${kinds[@]}"; do
        inner="${inner_of[${kind}]}"; status=0
        [[ "$(stat -c '%G %a' "${inner}")" == "${PROJECTS_GROUP} 750" ]] || status=1
        report_row "${label}: the directory inside the ${kind} one keeps its group and does not take the setgid bit" \
            "${status}" "$(stat -c '%G %a' "${inner}")"
    done
    status=0
    (( rc == 0 )) && [[ "$(stat -c '%G %a' "${tree}/plain")" == "${SANDBOX_GROUP} 2750" ]] || status=1
    report_row "${label}: the directory beside the parents is normalized and the walk exits 0" \
        "${status}" "exit ${rc}, $(stat -c '%G %a' "${tree}/plain")"
}
if select_utf8_locale utf8_locale "ai-tools-setgid's listing rows"; then
    drive_listing_rows "listed under a UTF-8 locale" "${utf8_locale}"
    drive_listing_rows "control, listed under C" C
fi

# ── The directory reader ─────────────────────────────────────────────────────────────────────────────────────────────
# The walk leaves a directory its reader shows already in order without a pinned read, and takes _safe_setgid for every
# other. The stubbed copy logs each pinned `stat` as `pin <path>`, so a row reads which directories were pinned. Each
# row that ends like the walk without the reader is run twice over a tree built the same way at the same path,
# the second time through a copy in which the reader's function is unset, the walk of a library that does not define it:
# the tree, stderr, the exit status and every log record but the reader's own two are equal.
section "ai-tools-setgid: a directory already in order is left without a pinned read"
# make_helper_copy <from> <to> <text>: <from> with <text> inserted after it loads project-permissions.lib.sh.
make_helper_copy() {
    awk -v text="$3" '{ print } /^source .*project-permissions\.lib\.sh/ && !done { print text; done = 1 }' "$1" > "$2"
    if cmp -s "$1" "$2"; then fail "the copy $2 does not carry its change -- the rows that run it are not evidence"; fi
}
without_reader='unset -f ai_tools_project_permissions__read_directory_acl_records'
# The stubbed copies give a record a minute, so a loaded host does not end the reader's use where a row is about another
# thing. The rows on a reader that does not answer run a copy with the helper's own time.
record_time_line="$(command grep -x 'readonly _AI_TOOLS_SETGID__RECORD_TIME=[0-9]*' "${HELPER}" || true)"
sed -i 's/^readonly _AI_TOOLS_SETGID__RECORD_TIME=.*/readonly _AI_TOOLS_SETGID__RECORD_TIME=6000/' "${TESTDIR}/setgid-stubbed"
status=0
[[ "${record_time_line}" == *=500 ]] && command grep -qx 'readonly _AI_TOOLS_SETGID__RECORD_TIME=6000' "${TESTDIR}/setgid-stubbed" || status=1
report_row "control: a record has 5 seconds in the helper and a minute in the stubbed copy" "${status}" "[${record_time_line}]"
make_helper_copy "${HELPER}" "${TESTDIR}/setgid-without-reader" "${without_reader}"
make_helper_copy "${TESTDIR}/setgid-stubbed" "${TESTDIR}/setgid-stubbed-without-reader" "${without_reader}"
walk_logs="${TESTDIR}/walk-logs"
# drive_walk <copy> <tree>: run <copy> over <tree>. Sets WALK_RC, WALK_ERR, WALK_RECORDS (the file sink's lines
# without their time and PID), WALK_PASSED_OVER (the logged count) and WALK_PINNED (the paths pinned, in order: `.`
# for the tree, one in it relative to it, one in the tree's `-outside` sibling as `outside/<name>`; the libraries pin
# their own files elsewhere). A byte on stdout is a failure of its own, since under the handback daemon that stream is
# the socket.
drive_walk() {
    rm -rf "${walk_logs}"; mkdir -p "${walk_logs}"; : > "${walk_log}"; WALK_RC=0
    AI_TOOLS_LOG_DIR="${walk_logs}" WALK_STUB_LOG="${walk_log}" setsid bash -p "$1" "$2" < /dev/null \
        > "${TESTDIR}/walk.out" 2> "${TESTDIR}/walk.err" || WALK_RC=$?
    WALK_ERR="$(cat "${TESTDIR}/walk.err")"
    WALK_RECORDS="$(sed -E 's/^[^ ]+ ([A-Z]+) +\[[0-9]+\] /\1 /' "${walk_logs}/setgid.log" 2>/dev/null)" || WALK_RECORDS=""
    WALK_PASSED_OVER="$(sed -n 's/^INFO directories already in order under .*: //p' <<< "${WALK_RECORDS}")"
    local line; WALK_PINNED=""
    while IFS= LC_ALL=C read -r line; do
        case "${line}" in
            "pin $2") WALK_PINNED+=". " ;;
            "pin $2/"*) WALK_PINNED+="${line#"pin $2/"} " ;;
            "pin $2-outside/"*) WALK_PINNED+="outside/${line#"pin $2-outside/"} " ;;
        esac
    done < "${walk_log}"
    if [[ -s "${TESTDIR}/walk.out" ]]; then
        fail "the walk over $2 wrote to its stdout: $(head -c 200 "${TESTDIR}/walk.out")"
    fi
}
describe_tree() {  # describe_tree <dir>: every path's owner, group, mode and ACL
    ( cd "$1" && find . -printf '%p %U %G %m\n' | LC_ALL=C sort && getfacl -R -P -n . 2>/dev/null )
}
# compare_walks <name> <builder> <copy> <copy-without-reader>: build a tree with <builder> <tree> <outside> and walk it
# with each copy, that without the reader first, so WALK_* and the tree are the other's afterwards. A builder
# that writes ${walk_listing} replaces the paths find lists.
walk_tree="${TESTDIR}/walk-tree" walk_outside="${TESTDIR}/walk-tree-outside" walk_listing="${TESTDIR}/walk-listing-paths"
compare_walks() {
    local name="$1" builder="$2" copy status=0
    local -a ends=()
    mk_allowlist "@ ${walk_tree}"
    for copy in "$4" "$3"; do
        rm -rf "${walk_tree}" "${walk_outside}" "${walk_listing}"; mkdir -p "${walk_tree}" "${walk_outside}/inner"
        "${builder}" "${walk_tree}" "${walk_outside}"
        WALK_STUB_LISTING="${walk_listing}" drive_walk "${copy}" "${walk_tree}"
        ends+=( "exit ${WALK_RC}"$'\n'"${WALK_ERR}"$'\n'"$(describe_tree "${walk_tree}")"$'\n'"$(describe_tree "${walk_outside}")
$(sed -e '/^INFO directories already in order/d' -e '/^WARNING the directory reader stopped/d' <<< "${WALK_RECORDS}")" )
    done
    [[ "${ends[0]}" == "${ends[1]}" ]] || status=1
    report_row "${name}: the walk ends like the one without the reader" "${status}" \
        "$(diff <(printf '%s\n' "${ends[0]}") <(printf '%s\n' "${ends[1]}") || true)"
}
settle_as_claimed() {  # settle_as_claimed <dir>: the group, setgid bit and ACL a claim leaves on each directory
    local entries="user:${PROJECTS_USER}:rwx,group:${SANDBOX_GROUP}:rwx,mask::rwx,other::---"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "$1"
    setfacl -R -m "${entries}" "$1"; setfacl -R -d -m "${entries}" "$1"
    find "$1" -type d -exec chmod g+s {} +
}
set_out_of_order() { chgrp "${PROJECTS_GROUP}" "$@"; chmod g-s "$@"; }
list_paths() { printf '%s\0' "$@" > "${walk_listing}"; }  # the listing a builder gives the walk

pr="${TESTDIR}/passed-over"
mkdir -p "${pr}/first/inner" "${pr}/second"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${pr}"; chmod -R 0750 "${pr}"
set_out_of_order "${pr}" "${pr}/first" "${pr}/first/inner" "${pr}/second"
mk_allowlist "@ ${pr}"
drive_walk "${TESTDIR}/setgid-stubbed" "${pr}"
status=0; [[ "$(wc -w <<< "${WALK_PINNED}")" == 4 && "${WALK_PASSED_OVER}" == 0 && "${WALK_RC}" == 0 ]] || status=1
report_row "control: over a tree out of order the walk pins each directory and counts none in order" "${status}" \
    "exit ${WALK_RC}, pinned [${WALK_PINNED}], counted [${WALK_PASSED_OVER}]"
settle_as_claimed "${pr}"
drive_walk "${TESTDIR}/setgid-stubbed" "${pr}"
status=0; [[ -z "${WALK_PINNED}" && "${WALK_PASSED_OVER}" == 4 && "${WALK_RC}" == 0 && -z "${WALK_ERR}" ]] || status=1
report_row "over a settled tree the walk does not pin a directory and counts each one in order" "${status}" \
    "exit ${WALK_RC}, pinned [${WALK_PINNED}], counted [${WALK_PASSED_OVER}], ${WALK_ERR}"
set_out_of_order "${pr}/first/inner"
drive_walk "${TESTDIR}/setgid-stubbed" "${pr}"
status=0; [[ "${WALK_PINNED}" == "first/inner " && "${WALK_PASSED_OVER}" == 3 ]] && has_setgid_in_group "${pr}/first/inner" || status=1
report_row "with one directory out of order the walk pins that one alone and normalizes it" "${status}" \
    "pinned [${WALK_PINNED}], counted [${WALK_PASSED_OVER}], $(stat -c '%G %a' "${pr}/first/inner")"

# One directory for each state the walk leaves, in the sandbox group with the setgid bit and holding a directory
# out of order, beside one in order and one out of order.
build_mixed_tree() {
    mkdir -p "$1/in-order" "$1/out-of-order" "$1/sealed/inner" "$1/held/inner" "$1/entry/inner"
    settle_as_claimed "$1"
    set_out_of_order "$1/out-of-order" "$1/sealed/inner" "$1/held/inner" "$1/entry/inner"
    setfacl -b "$1/sealed"; chmod 2700 "$1/sealed"
    setfacl -n -m "user:65533:rwx,mask::r-x" "$1/entry"
    if ${foreign}; then chown nobody "$1/held"; fi
}
compare_walks "a first walk over each state the walk leaves" build_mixed_tree "${HELPER}" "${TESTDIR}/setgid-without-reader"
status=0; (( ${WALK_PASSED_OVER:-0} >= 1 )) || status=1
report_row "control: the installed helper counts a directory in order in that walk" "${status}" "counted [${WALK_PASSED_OVER}]"
status=0; [[ "$(command grep -c '^INFO left 1 owner-only path(s) under ' <<< "${WALK_RECORDS}")" == 1 ]] || status=1
report_row "the owner-only directory is counted in that walk's log" "${status}" "${WALK_RECORDS}"

build_unread_acl_tree() {
    mkdir -p "$1/fail-getfacl/inner"; settle_as_claimed "$1"; set_out_of_order "$1/fail-getfacl" "$1/fail-getfacl/inner"
    inner_before="$(describe_inner "$1/fail-getfacl/inner")"
}
describe_inner() { stat -c '%U %G %a' "$1"; getfacl -c -p -n "$1" 2>/dev/null; }  # its owner, group, mode and ACL
compare_walks "a directory out of order whose pinned ACL read fails" build_unread_acl_tree \
    "${TESTDIR}/setgid-stubbed" "${TESTDIR}/setgid-stubbed-without-reader"
status=0
command grep -qx MSG-E2V9 <<< "${WALK_ERR}" && command grep -q 'changes on 1 directory ' <<< "${WALK_ERR}" \
    && [[ "${inner_before}" == "$(describe_inner "${walk_tree}/fail-getfacl/inner")" ]] || status=1
report_row "that directory is counted once as unverified and the one under it is left" "${status}" "${WALK_ERR}"

# A directory in order whose default ACL alone holds another account's entry. The directory under it is made ahead
# of that entry, which it would inherit.
for default_entry in "" "user:65533:rwx,mask::r-x"; do
    rm -rf "${walk_tree}"; mkdir -p "${walk_tree}/outer/inner"; settle_as_claimed "${walk_tree}"
    set_out_of_order "${walk_tree}/outer/inner"
    [[ -z "${default_entry}" ]] || setfacl -n -d -m "${default_entry}" "${walk_tree}/outer"
    inner_before="$(describe_inner "${walk_tree}/outer/inner")"
    mk_allowlist "@ ${walk_tree}"; drive_walk "${TESTDIR}/setgid-stubbed" "${walk_tree}"
    status=0
    if [[ -n "${default_entry}" ]]; then
        command grep -qx MSG-R9N6 <<< "${WALK_ERR}" && command grep -q 'changes on 1 directory ' <<< "${WALK_ERR}" \
            && [[ "${inner_before}" == "$(describe_inner "${walk_tree}/outer/inner")" && "${WALK_PINNED}" == "outer " ]] \
            || status=1
        report_row "a directory whose default ACL alone holds another account's masked entry is left with the one under it" \
            "${status}" "pinned [${WALK_PINNED}], ${WALK_ERR}"
    else
        [[ "${WALK_PINNED}" == "outer/inner " && -z "${WALK_ERR}" ]] && has_setgid_in_group "${walk_tree}/outer/inner" || status=1
        report_row "control: without that entry the outer directory is passed over and the one under it normalized" \
            "${status}" "pinned [${WALK_PINNED}], ${WALK_ERR}"
    fi
done

section "ai-tools-setgid: a directory that changed ahead of its turn is not passed over"
# Each builder makes the change and then lists the paths as they were, so the walk meets it at the directory's turn.
# expect_not_passed_over <name> <builder> <pinned>: the walks are alike, the two directories beside it are in order.
expect_not_passed_over() {
    local status=0
    compare_walks "$1" "$2" "${TESTDIR}/setgid-stubbed" "${TESTDIR}/setgid-stubbed-without-reader"
    [[ "${WALK_PASSED_OVER}" == 2 && "${WALK_PINNED}" == "$3" ]] || status=1
    report_row "$1: it is not passed over, and the directories beside it are" "${status}" \
        "counted [${WALK_PASSED_OVER}], pinned [${WALK_PINNED}]"
}
build_listed_tree() { mkdir -p "$1/turn/inner" "$1/last"; settle_as_claimed "$1"; }
build_absent() { build_listed_tree "$@"; rm -r "$1/turn"; list_paths "$1" "$1/turn" "$1/last"; }
# The operator holds each replacement, since _safe_setgid leaves another account's ahead of its pin.
build_file() { build_absent "$@"; : > "$1/turn"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1/turn"; }
build_symlink() {
    build_absent "$@"; settle_as_claimed "$2"; ln -s "$2/inner" "$1/turn"
    chown -h "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1/turn"
}
build_out_of_order() {
    build_absent "$@"; mkdir "$1/turn"; setfacl -b "$1/turn"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1/turn"
    chmod 0750 "$1/turn"; chmod g-s "$1/turn"
}
build_renamed_ancestor() { build_listed_tree "$@"; mv "$1/turn" "$1/renamed"; list_paths "$1" "$1/turn/inner" "$1/last"; }
build_symlinked_ancestor() { build_renamed_ancestor "$@"; settle_as_claimed "$2"; ln -s "$2" "$1/turn"; }
build_line_feed() { mkdir -p "$1/turn"$'\n' "$1/last"; settle_as_claimed "$1"; }
expect_not_passed_over "a directory gone at its turn" build_absent ""
status=0; command grep -qx "stat ${walk_tree}/turn" "${walk_log}" || status=1
report_row "a directory gone at its turn is looked at by the pinned path" "${status}" "$(cat "${walk_log}")"
expect_not_passed_over "a directory replaced by a file" build_file "turn "
expect_not_passed_over "a directory replaced by a symlink to one in order" build_symlink "outside/inner "
expect_not_passed_over "a directory replaced by one out of order" build_out_of_order "turn "
expect_not_passed_over "a directory whose ancestor was renamed" build_renamed_ancestor ""
status=0; command grep -qx "stat ${walk_tree}/turn/inner" "${walk_log}" || status=1
report_row "a directory whose ancestor was renamed is looked at by the pinned path" "${status}" "$(cat "${walk_log}")"
expect_not_passed_over "a directory whose ancestor is a symlink out of the project" build_symlinked_ancestor "outside/inner "
expect_not_passed_over "a name ending in a line feed" build_line_feed "turn "

section "ai-tools-setgid: a directory reader that fails"
# A copy whose reader is a program of the row's: it answers each directory as in order and records each request and its
# own PID. At its second request it does what STANDIN_MODE names; `closed` closes its requests ahead of its first
# answer, so the walk's next write fails, and `deaf` does not read a request at all. It ends in exec, as the library's
# function does, so the coprocess is the program.
make_helper_copy "${TESTDIR}/setgid-stubbed" "${TESTDIR}/setgid-stand-in" '
ai_tools_project_permissions__read_directory_acl_records() {
    printf "%s\\n" "${BASHPID}" > "${STANDIN_PID_FILE}"
    exec /usr/bin/python3 -I "${STANDIN_PROGRAM}"
}'
sed "s/^readonly _AI_TOOLS_SETGID__RECORD_TIME=.*/${record_time_line}/" "${TESTDIR}/setgid-stand-in" > "${TESTDIR}/setgid-stand-in-own-time"
cat > "${TESTDIR}/stand-in.py" <<'STANDIN'
import os, signal, time
mode, requests_file = os.environ["STANDIN_MODE"], os.environ["STANDIN_REQUESTS"]
fields = [b"d", b"2770", os.environ["STANDIN_UID"].encode(), os.environ["STANDIN_GID"].encode()]
in_order = b"user::rwx\ngroup::rwx\nother::---"
def answer(path, text=in_order):
    os.write(1, b"".join(field + b"\0" for field in [b"acl", path] + fields + [text]))
if mode == "deaf":
    time.sleep(60)
pending, count = b"", 0
while True:
    data = os.read(0, 65536)
    if not data:
        break
    *requests, pending = (pending + data).split(b"\0")
    for path in requests:
        count += 1
        with open(requests_file, "ab") as requests_log:
            requests_log.write(path + b"\n")
        if mode == "closed":
            os.close(0)
            answer(path)
            time.sleep(60)
        elif count != 2 or mode == "answering":
            answer(path)
        elif mode == "exit":
            raise SystemExit(0)
        elif mode == "killed":
            os.kill(os.getpid(), signal.SIGKILL)
        elif mode == "part":
            os.write(1, b"acl\0" + path + b"\0d\0")
            raise SystemExit(0)
        elif mode == "other-path":
            answer(path + b"-other")
        elif mode == "over-length":
            answer(path, in_order + b"\n" * 5000)  # its first 4097 bytes read as a directory in order
        elif mode == "silent":
            time.sleep(60)
STANDIN
chmod 0644 "${TESTDIR}/stand-in.py"
export STANDIN_PROGRAM="${TESTDIR}/stand-in.py" STANDIN_PID_FILE="${TESTDIR}/stand-in.pid" \
    STANDIN_REQUESTS="${TESTDIR}/stand-in.requests" STANDIN_MODE="" STANDIN_UID="${PROJECTS_UID}" STANDIN_GID=""
STANDIN_GID="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)"
build_reader_tree() {  # three directories in order and one out of order, listed last
    mkdir -p "$1/first" "$1/second" "$1/third"; settle_as_claimed "$1"; set_out_of_order "$1/third"
    list_paths "$1" "$1/first" "$1/second" "$1/third"; : > "${STANDIN_REQUESTS}"
}
if [[ -x /usr/bin/python3 ]]; then
    ended="it ended ahead of a whole answer" late="its answer did not come in time"
    for mode_row in "exit|a reader that exits part-way|${ended}" "killed|a reader ended by SIGKILL|${ended}" \
            "part|a reader that exits inside a record|${ended}" \
            "other-path|a reader that answers for another path|it answered for another path" \
            "closed|a reader that closed its requests|it did not take the request" \
            "over-length|a record whose ACL text is over its length|its answer is over its length" \
            "silent|a reader that stops answering|${late}" "deaf|a reader that does not read its requests|${late}"; do
        IFS='|' read -r STANDIN_MODE mode_name want_reason <<< "${mode_row}"
        stand_in_copy="${TESTDIR}/setgid-stand-in"
        [[ "${want_reason}" != "${late}" ]] || stand_in_copy+="-own-time"
        compare_walks "${mode_name}" build_reader_tree "${stand_in_copy}" "${TESTDIR}/setgid-stubbed-without-reader"
        want_pinned="first second third " want_count=1 want_stop="${walk_tree}/first"
        if [[ "${STANDIN_MODE}" == deaf ]]; then
            want_pinned=". first second third " want_count=0 want_stop="${walk_tree}"
        fi
        status=0
        [[ "${WALK_PINNED}" == "${want_pinned}" && "${WALK_PASSED_OVER}" == "${want_count}" ]] || status=1
        [[ "$(command grep '^WARNING the directory reader stopped' <<< "${WALK_RECORDS}")" \
            == "WARNING the directory reader stopped at ${want_stop} (${want_reason}): this directory and each later one were read without it" ]] \
            || status=1
        report_row "${mode_name}: its directory and each later one are pinned, under one warning naming it and why" "${status}" \
            "pinned [${WALK_PINNED}], counted [${WALK_PASSED_OVER}], ${WALK_RECORDS}"
        status=1 reader_pid="$(cat "${STANDIN_PID_FILE}")"
        # A process that ended and is not reaped yet has no command line, and one that took its PID has another.
        for (( attempt = 0; attempt < 300; attempt++ )); do
            reader_command="$(tr '\0' ' ' 2>/dev/null < "/proc/${reader_pid}/cmdline" || true)"
            if [[ "${reader_command}" != *"${STANDIN_PROGRAM}"* ]]; then status=0; break; fi
            sleep 0.1
        done
        report_row "${mode_name}: its process is gone after the walk" "${status}" "PID ${reader_pid}"
    done

    # A directory whose own ACL text is over 4096 characters is answered unread, and the reader stays in use.
    rm -rf "${walk_tree}"; mkdir -p "${walk_tree}/long-acl" "${walk_tree}/plain"; settle_as_claimed "${walk_tree}"
    { printf 'mask::rwx\n'; for (( index = 0; index < 210; index++ )); do printf 'user:%d:rwx\n' "$(( 4000000001 + index ))"; done
    } > "${TESTDIR}/long.acl"
    if setfacl -n -M "${TESTDIR}/long.acl" "${walk_tree}/long-acl" 2>/dev/null; then
        long_acl_text="$(getfacl -c -p -n -E "${walk_tree}/long-acl")"
        status=0; (( ${#long_acl_text} > 4096 )) || status=1
        report_row "control: that directory's ACL text is over 4096 characters" "${status}" "${#long_acl_text} characters"
        list_paths "${walk_tree}" "${walk_tree}/long-acl" "${walk_tree}/plain"  # one more request follows its answer
        mk_allowlist "@ ${walk_tree}"
        WALK_STUB_LISTING="${walk_listing}" drive_walk "${TESTDIR}/setgid-stubbed" "${walk_tree}"
        status=0
        [[ "${WALK_PINNED}" == "long-acl " && "${WALK_PASSED_OVER}" == 2 && "${WALK_RECORDS}" != *"reader stopped"* ]] || status=1
        report_row "a directory whose ACL text is over the reader's length is pinned and the reader stays in use" \
            "${status}" "pinned [${WALK_PINNED}], counted [${WALK_PASSED_OVER}], ${WALK_RECORDS}"
    else
        skip_required "a directory whose ACL text is over the reader's length" "${TESTDIR} does not hold an ACL of 210 named entries"
    fi

    # A record whose path ends in an incomplete multibyte character is read whole under each locale.
    build_incomplete_character_tree() {
        mkdir -p "$1/name-${listing_byte}" "$1/plain"; settle_as_claimed "$1"
        list_paths "$1/name-${listing_byte}" "$1/plain"; : > "${STANDIN_REQUESTS}"
    }
    drive_record_locale() {  # drive_record_locale <label> <locale>
        local status=0
        rm -rf "${walk_tree}"; mkdir -p "${walk_tree}"; build_incomplete_character_tree "${walk_tree}"
        mk_allowlist "@ ${walk_tree}"
        STANDIN_MODE=answering LC_ALL="$2" WALK_STUB_LISTING="${walk_listing}" drive_walk "${TESTDIR}/setgid-stand-in" "${walk_tree}"
        [[ "${WALK_PASSED_OVER}" == 2 && -z "${WALK_PINNED}" && "${WALK_RECORDS}" != *"reader stopped"* ]] || status=1
        report_row "$1: a record for a name ending in an incomplete character and the next one read whole" "${status}" \
            "counted [${WALK_PASSED_OVER}], pinned [${WALK_PINNED}], ${WALK_RECORDS}"
    }
    if select_utf8_locale record_locale "ai-tools-setgid's record under a UTF-8 locale"; then
        drive_record_locale "under a UTF-8 locale" "${record_locale}"
    fi
    drive_record_locale "control, under C" C

    # A path longer than a request may be is not written to the reader and takes _safe_setgid. The kernel refuses a name
    # of that length whether or not a directory is there, so the fixture does not make one.
    build_long_path_tree() {
        local segment long_path="$1"
        mkdir -p "$1/plain"; settle_as_claimed "$1"
        printf -v segment '%0200d' 0
        while (( ${#long_path} <= 4096 )); do long_path+="/${segment}"; done
        list_paths "$1" "${long_path}" "$1/plain"; : > "${STANDIN_REQUESTS}"
    }
    STANDIN_MODE=answering
    compare_walks "a path over 4096 bytes" build_long_path_tree "${TESTDIR}/setgid-stand-in" "${TESTDIR}/setgid-stubbed-without-reader"
    status=0
    [[ "$(cat "${STANDIN_REQUESTS}")" == "${walk_tree}"$'\n'"${walk_tree}/plain" && "${WALK_PASSED_OVER}" == 2 ]] || status=1
    report_row "a path over 4096 bytes is not written to the reader, which stays in use" "${status}" \
        "counted [${WALK_PASSED_OVER}], requests of $(awk '{ print length($0) }' "${STANDIN_REQUESTS}" | tr '\n' ' ')bytes"
    status=0
    [[ "$(awk '/^stat / && length($0) > 4101' "${walk_log}")" == "stat ${walk_tree}/0"* ]] && command grep -qx MSG-N4Y8 <<< "${WALK_ERR}" || status=1
    report_row "a path over 4096 bytes takes the pinned path, which counts it as failed" "${status}" "${WALK_ERR}"
else
    skip_required "a directory reader that fails" "/usr/bin/python3 not installed"
fi

section "ai-tools-setgid: the record that reads as a directory in order"
# _ai_tools_setgid__is_directory_in_order, read out of the installed helper as text, over one record for each condition
# that does not hold, beside the records that are in order. Each is asked twice, the second time from the kept status.
read_functions in_order_text "${HELPER}" _ai_tools_setgid__is_directory_in_order || { finish; exit 1; }
# The rows run in a bash of their own, since the harness holds PROJECTS_UID readonly, and print one `<status>\t<name>`
# line each.
cat > "${TESTDIR}/in-order-rows.sh" <<'IN_ORDER_ROWS'
set -uo pipefail
# shellcheck source=/dev/null
source /usr/local/lib/ai-tools/owner-only.lib.sh
# shellcheck source=/dev/null
source /usr/local/lib/ai-tools/project-permissions.lib.sh
PROJECTS_UID=5001 SANDBOX_UID=5002 _AI_TOOLS_SETGID__SANDBOX_GID=6001 _AI_TOOLS_SETGID__OPERATORS_GROUP_ID=6002
declare -A _AI_TOOLS_SETGID__ACL_STATUSES=(); _AI_TOOLS_SETGID__ACL_STATUS_LIMIT=64
eval "$1"
row() {  # row <want> <name> <record-fields...>, the directory asked about being the first field's /p or the area's
    local want="$1" name="$2" dir="$3" first=0 second=0
    shift 3
    _ai_tools_setgid__is_directory_in_order "${dir}" "$@" || first=$?
    _ai_tools_setgid__is_directory_in_order "${dir}" "$@" || second=$?
    if (( first == want && second == want )); then printf '0\t%s\n' "${name}"; else printf '1\t%s\n' "${name}"; fi
}
acl=$'user::rwx\nuser:5001:rwx\ngroup::rwx\ngroup:6001:rwx\nmask::rwx\nother::---'
other=$'user::rwx\nuser:7:rwx\ngroup::rwx\nmask::r-x\nother::---' operators=$'user::rwx\ngroup::rwx\ngroup:6002:rwx\nmask::r-x\nother::---'
default=$'\ndefault:user::rwx\ndefault:user:7:rwx\ndefault:group::rwx\ndefault:mask::r-x\ndefault:other::---'
area=/var/opt/ai-tools/sandbox-projects/p
row 0 "in order: the operator's directory" /p acl /p d 2770 5001 6001 "${acl}"
row 0 "in order: the sandbox account's directory" /p acl /p d 2770 5002 6001 "${acl}"
row 0 "in order: another account's entry the owner's permissions hold back" /p acl /p d 2570 5001 6001 "${other}"
row 0 "in order: the operators group's masked entry inside the clone area" "${area}" acl "${area}" d 2770 5001 6001 "${operators}"
row 1 "not in order: that entry outside the clone area" /p acl /p d 2770 5001 6001 "${operators}"
row 1 "not in order: an unread record" /p unread /p "" "" "" "" ENOENT
row 1 "not in order: a record for another path" /p acl /q d 2770 5001 6001 "${acl}"
row 1 "not in order: a type other than a directory" /p acl /p f 2770 5001 6001 "${acl}"
row 1 "not in order: a third account's directory" /p acl /p d 2770 7 6001 "${acl}"
row 1 "not in order: another group" /p acl /p d 2770 5001 7 "${acl}"
row 1 "not in order: no setgid bit" /p acl /p d 770 5001 6001 "${acl}"
row 1 "not in order: an owner-only mode" /p acl /p d 2700 5001 6001 "${acl}"
row 1 "not in order: a mode that is not one" /p acl /p d 27x0 5001 6001 "${acl}"
row 1 "not in order: another account's masked access entry" /p acl /p d 2770 5001 6001 "${other}"
row 1 "not in order: another account's masked default entry" /p acl /p d 2770 5001 6001 "${acl}${default}"
row 1 "not in order: an ACL text that does not parse" /p acl /p d 2770 5001 6001 "user::rwz"
row 1 "not in order: an empty ACL text" /p acl /p d 2770 5001 6001 ""
IN_ORDER_ROWS
in_order_rows="$(bash "${TESTDIR}/in-order-rows.sh" "${in_order_text}")" || true
status=0; [[ "$(wc -l <<< "${in_order_rows}")" == 17 ]] || status=1
report_row "every record of the table was decided" "${status}" "${in_order_rows}"
while IFS=$'\t' read -r status name; do
    [[ -z "${name}" ]] || report_row "${name}" "${status}"
done <<< "${in_order_rows}"

# ── One registry read, the owner resolution's ────────────────────────────────
# The walk decides from the arrays its owner resolution published.
section "ai-tools-setgid: the walk reads the published registry arrays"
# build_registry_tree <tree>: three directories beside the root, one inside another, in the projects user's group
# and without the setgid bit, so a directory the walk left and one it normalized read apart.
build_registry_tree() {
    mkdir -p "$1/beside" "$1/excluded/inside"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"
    chmod 0770 "$1" "$1/beside" "$1/excluded" "$1/excluded/inside"
    chmod g-s "$1" "$1/beside" "$1/excluded" "$1/excluded/inside"
}
# read_registry_tree <tree>: the group and mode of each of its directories on one line, the root first.
read_registry_tree() { stat -c '%G:%a' "$1" "$1/beside" "$1/excluded" "$1/excluded/inside" | tr '\n' ' '; }
# walk_registry_tree <helper> <tree> <registry-line>...: build the tree, write the registry and run <helper> over it.
# Sets walk_before and walk_after to the tree's state, walk_rc to the status and walk_err to the stderr.
walk_registry_tree() {
    local helper="$1" tree="$2"; shift 2
    build_registry_tree "${tree}"; mk_allowlist "$@"
    walk_before="$(read_registry_tree "${tree}")" walk_rc=0
    walk_err="$(setsid bash -p "${helper}" "${tree}" < /dev/null 2>&1 >/dev/null)" || walk_rc=$?
    walk_after="$(read_registry_tree "${tree}")"
    walk_state="rc=${walk_rc} before=${walk_before}after=${walk_after}stderr=${walk_err}"
}
left="${PROJECTS_GROUP}:770 " normalized="${SANDBOX_GROUP}:2770 "
all_left="${left}${left}${left}${left}" all_normalized="${normalized}${normalized}${normalized}${normalized}"

export REGISTRY_READS="${TESTDIR}/registry-reads"
: > "${REGISTRY_READS}"
make_helper_copy "${HELPER}" "${TESTDIR}/setgid-counting" 'eval "counted_$(declare -f ai_tools_conf__load_allowlist)"
ai_tools_conf__load_allowlist() { echo read >> "${REGISTRY_READS}"; counted_ai_tools_conf__load_allowlist "$@"; }'
walk_registry_tree "${TESTDIR}/setgid-counting" "${TESTDIR}/registry-counted" "@ ${TESTDIR}/registry-counted"
registry_reads="$(command grep -c '' "${REGISTRY_READS}" || true)"
status=0; [[ "${walk_state}" == "rc=0 before=${all_left}after=${all_normalized}stderr=" && "${registry_reads}" == 1 ]] || status=1
report_row "a walk over several directories reads the registry once" "${status}" "${registry_reads} read(s), ${walk_state}"

# A directory under a `!` line keeps its group and mode with the directory inside it, and the same tree without the line
# is normalized whole.
walk_registry_tree "${HELPER}" "${TESTDIR}/registry-excluded" "@ ${TESTDIR}/registry-excluded" "! ${TESTDIR}/registry-excluded/excluded"
status=0; [[ "${walk_state}" == "rc=0 before=${all_left}after=${normalized}${normalized}${left}${left}stderr=" ]] || status=1
report_row "a directory under a registry exclusion and the one inside it are left, and the one beside them is normalized" \
    "${status}" "${walk_state}"
walk_registry_tree "${HELPER}" "${TESTDIR}/registry-included" "@ ${TESTDIR}/registry-included"
status=0; [[ "${walk_state}" == "rc=0 before=${all_left}after=${all_normalized}stderr=" ]] || status=1
report_row "control: the same tree without the exclusion is normalized whole" "${status}" "${walk_state}"

# Beside an operator.lib.sh that does not publish the arrays, the state an install passes through: exit 0 and no walk.
# An array counted while unset would end the helper at 1 with bash's own message. Each copy takes one line after its
# owner resolution, the control's a no-op.
for inserted in ':' 'unset AI_TOOLS_OPERATOR__RESOLVED_ALLOWED_DIRECTORIES AI_TOOLS_OPERATOR__RESOLVED_EXCLUSION_PATTERNS'; do
    if [[ "${inserted}" == ':' ]]; then
        copy_name=setgid-published want_after="${all_normalized}"
        row="control: the copy with the published arrays normalizes the tree"
    else
        copy_name=setgid-unpublished want_after="${all_left}"
        row="a library that does not publish the registry's arrays leaves the tree as it was at exit 0"
    fi
    awk -v text="${inserted}" '{ print } /^ai_tools_operator__resolve_owner "/ && !done { print text; done = 1 }' \
        "${HELPER}" > "${TESTDIR}/${copy_name}"
    status=0; ! cmp -s "${HELPER}" "${TESTDIR}/${copy_name}" || status=1
    report_row "fixture: ${copy_name} carries its inserted line" "${status}" "no line of ${HELPER} resolves the owner where this reads it"
    walk_registry_tree "${TESTDIR}/${copy_name}" "${TESTDIR}/tree-${copy_name}" "@ ${TESTDIR}/tree-${copy_name}"
    status=0; [[ "${walk_state}" == "rc=0 before=${all_left}after=${want_after}stderr=" ]] || status=1
    report_row "${row}" "${status}" "${walk_state}"
done

finish
