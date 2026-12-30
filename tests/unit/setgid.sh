#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/setgid.sh
# Hermetic unit tests for the deployed ai-tools-setgid helper: project setgid + group normalization, the secret-dir
# skip, the owner guard, and the directories it leaves where the claim's mask would bring another account's entry
# into effect, a start inside one among them. Installed helper against a /tmp testdir with a dummy allowlist; no path
# outside the testdir is touched.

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
# `vanish` ahead of the pin, and find exits 1 after its listing where asked. `bash -p` runs the copy as the helper runs.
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
    if [[ "${WALK_STUB_TRANSLATE:-0}" == 1 && "${LC_ALL:-}" != C ]]; then
        command stat "$@" | sed -e 's/directory$/adresář/'
        return "${PIPESTATUS[0]}"
    fi
    command stat "$@"
}
find() {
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

finish
