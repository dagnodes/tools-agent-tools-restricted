#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/setfacl.sh
# Hermetic unit tests for the deployed ai-tools-setfacl helper: the group-permission ACL it applies at project claim,
# the opt-in `--with-git` .git normalization (group + setgid + ACL), its owner guard, its secret/exclusion/skip-list
# skips, and the paths it leaves where the mask it writes would bring another account's entry into effect. Runs
# the installed helper against a /tmp testdir with a dummy allowlist (AI_TOOLS_ALLOWLIST); reads and does not write
# a path outside the testdir.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-setfacl"
section "ai-tools-setfacl: project ACL normalization (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "ai-tools-setfacl" "not installed at ${HELPER}"; finish; exit
elif ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    skip "ai-tools-setfacl" "setfacl/getfacl not available"; finish; exit
fi

mktestdir
# The shipped secret set classifies every case: the loader's file hook names a path that does not exist, so no case
# reads the projects user's own secret-patterns. A case that drives a file of its own sets the hook for that run.
export AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/no-secret-patterns"
proj="${TESTDIR}/proj"
mkdir -p "${proj}/sub" "${proj}/noted" "${proj}/.git/objects" "${proj}/.env/inside" "${proj}/private/nested"
# Pin the fixture's directory modes. mktestdir chmods only TESTDIR, so these would otherwise inherit the RUNNER's umask
# -- and under umask 077 they land 0700, which the owner-only guard then skips, taking the whole tree (project root
# included) out of the walk. Mode is behaviour here, not cosmetics, so the test states it rather than inheriting it.
find "${proj}" -type d -exec chmod 0755 {} +
# sub is '!'-excluded by a plain line; noted by a line carrying an end-of-line comment, which the shared allowlist
# grammar accepts. A walk that read the second line raw would match no path against it and grant the excluded path.
mk_allowlist "@ ${proj}" "! ${proj}/sub" "! ${proj}/noted   # excluded"

if ! setfacl -m g:"${SANDBOX_GROUP}":rwX "${proj}" 2>/dev/null; then
    skip "ai-tools-setfacl" "filesystem does not support ACLs"; finish; exit
fi
setfacl -b "${proj}" 2>/dev/null || true       # undo the probe entry

# Fixtures (a fresh /tmp dir does not inherit setgid and no default ACL, so any ACL afterwards is attributable
# to the helper).
( umask 077; : > "${proj}/sub_restricted" )    # 600: group locked out
mv "${proj}/sub_restricted" "${proj}/restricted"
: > "${proj}/world";        chmod 0644 "${proj}/world"        # stray other-read
: > "${proj}/.env.local";   chmod 0644 "${proj}/.env.local"  # secret-named
: > "${proj}/.env/inside/k"                                   # secret subtree
: > "${proj}/.git/objects/o"                                  # .git tree (default: skipped)
: > "${proj}/.git/.env.local"                                 # secret-named inside .git
: > "${proj}/excluded"; mv "${proj}/excluded" "${proj}/sub/excluded"  # under '!' sub
: > "${proj}/noted/excluded"                                          # under the commented '!'
: > "${proj}/private/nested/k"                                       # inside the 0700 subtree
# Same reason as the directory fixtures: pin every file's mode, then restore the one fixture whose owner-only mode is
# the point (A2). Without this the runner's umask decides which files the owner-only guard skips, and the ACL assertions
# become umask-dependent.
find "${proj}" -type f -exec chmod 0644 {} +
chmod 0600 "${proj}/restricted"
# Owner-only DIRECTORY, set before the helper ever runs. Creating it afterwards would let it inherit proj's default ACL
# at birth, and the inherited entries (harmless -- a 0700 mode holds
# the mask at ---) would be indistinguishable from entries the helper wrote.
chmod 0700 "${proj}/private"
# The whole tree must be owned by the projects user, or the helper's owner guard skips it (fixtures are created here
# as root). 'foreign' is then re-owned to a third party to exercise that guard.
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj}"
if id nobody >/dev/null 2>&1; then
    : > "${proj}/foreign"; chown nobody:nobody "${proj}/foreign"; foreign=true
else
    foreign=false
fi

setsid "${HELPER}" "${proj}" < /dev/null > /dev/null 2>&1 || true

g()  { grep -qE "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }
dg() { grep -qE "^default:group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }
u()  { grep -qE "^user:${PROJECTS_USER}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }
du() { grep -qE "^default:user:${PROJECTS_USER}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }

# (A) project root carries the default ACL (group rwX + other denied).
droot="$(getfacl -p "${proj}" 2>/dev/null)"
if grep -qE "^default:group:${SANDBOX_GROUP}:rwx" <<<"${droot}" && grep -qE '^default:other::---' <<<"${droot}"; then
    pass "project root gets default group:${SANDBOX_GROUP}:rwX, other denied"
else
    fail "root default ACL missing/loose: $(tr '\n' ' ' <<<"${droot}")"
fi

# (A2) an owner-only file (0600) is left out of the agent's reach entirely -- no group entry, no operator entry, no mask
# raised. `setfacl -m` recalculates the mask, so granting here would give the agent EFFECTIVE rw while `ls -l` still
# shows `-rw-------`; the operator cannot review a grant they cannot see, so the claim honours the mode instead.
# secret-handling.rule.md tells operators to use `700 <you>:<you>` for exactly this, which only holds if the walk skips
# it.
fr="$(getfacl -p "${proj}/restricted" 2>/dev/null)"
if ! grep -qE "^(group:${SANDBOX_GROUP}|user:${PROJECTS_USER}):" <<<"${fr}" \
        && [[ "$(perm "${proj}/restricted")" == 600 ]]; then
    pass "an owner-only 0600 file gains no ACL and stays 600 (mask never raised)"
else
    fail "600 file was opened: $(perm "${proj}/restricted") $(tr '\n' ' ' <<<"${fr}")"
fi

# (A2b) the same for a DIRECTORY, and its whole subtree goes with it: an unreachable directory's contents cannot be
# granted through it, so descending would re-open what the parent sealed.
priv="${proj}/private"
mkdir -p "${priv}/nested"; : > "${priv}/nested/k"
chmod 700 "${priv}"; chmod 0644 "${priv}/nested/k"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${priv}"
setsid "${HELPER}" "${proj}" < /dev/null > /dev/null 2>&1 || true
if ! g "${priv}" && ! dg "${priv}" && [[ "$(perm "${priv}")" == 700 ]] \
        && ! g "${priv}/nested/k"; then
    pass "an owner-only 0700 directory and its whole subtree are skipped"
else
    fail "700 dir opened: $(perm "${priv}") dir_acl=$(getfacl -p "${priv}" 2>/dev/null | tr '\n' ' ')"
fi

# (A2c) the skip is REPORTED, not silent: under `--with-git` it means history the operator asked to share
# was not shared, so a quiet skip would leave them believing the opposite.
sealed_err="$(setsid "${HELPER}" "${proj}" < /dev/null 2>&1 >/dev/null || true)"
assert_msg MSG-C9Z6 "${sealed_err}" "owner-only skips are reported on stderr"

# (A3) self-heal: a file created later under a restrictive umask inherits group rw.
( umask 077; : > "${proj}/sub_born" ); mv "${proj}/sub_born" "${proj}/born"
if g "${proj}/born" && [[ "$(stat -c '%A' "${proj}/born")" == -rw-rw---* ]]; then
    pass "a file born later under umask 077 inherits group rw (self-heal)"
else
    fail "default ACL did not heal a new file: $(stat -c '%A' "${proj}/born")"
fi

# (A4) stray other-access stripped.
if grep -qE '^other::---' <<<"$(getfacl -p "${proj}/world" 2>/dev/null)"; then
    pass "stray other-access is stripped from existing files"
else
    fail "other access not stripped: $(stat -c '%A' "${proj}/world")"
fi

# (A5) the operator-named grant mirrors the group grant -- the operator's umask-independent access to agent-written
# files, so it co-writes without SANDBOX_GROUP membership. Asserted on a group-accessible file: an owner-only one is
# skipped outright (A2), so it would prove no property of the operator grant.
if grep -qE "^default:user:${PROJECTS_USER}:rwx" <<<"${droot}" && u "${proj}/world"; then
    pass "operator gains user:${PROJECTS_USER}:rwX (access + default), no group membership needed"
else
    fail "operator user ACL missing: root_default=$(grep -E '^default:user:' <<<"${droot}" | tr '\n' ' ') file=$(getfacl -p "${proj}/world" 2>/dev/null | grep -E '^user:' | tr '\n' ' ')"
fi

# (B) secret-named file and secret-dir subtree get NEITHER grant (group or operator), so a secret is exposed
# to neither the agent group nor a named operator entry.
if ! g "${proj}/.env.local" && ! g "${proj}/.env/inside/k" && ! dg "${proj}/.env" \
   && ! u "${proj}/.env.local" && ! du "${proj}/.env"; then
    pass "secret-named file and secret-dir subtree are left untouched (no group or operator ACL)"
else
    fail "a secret path was granted an ACL (exposed)"
fi

# (B2) skipped trees (.git) skipped; (B3) '!'-excluded subtree skipped.
if ! g "${proj}/.git/objects/o"; then pass "skipped trees (.git) are skipped"
else fail "a skipped-tree file was ACL'd"; fi
if ! g "${proj}/sub" && ! g "${proj}/sub/excluded"; then pass "'!'-excluded subtree is skipped"
else fail "an excluded path was ACL'd"; fi
if ! g "${proj}/noted" && ! g "${proj}/noted/excluded" && ! u "${proj}/noted/excluded"; then
    pass "'!'-excluded subtree is skipped when its line carries a comment (shared grammar)"
else fail "a subtree excluded by a commented line was ACL'd"; fi

# (B4) owner guard: a third-party-owned file gets neither grant.
if ${foreign}; then
    if ! g "${proj}/foreign" && ! u "${proj}/foreign"; then pass "a third-party-owned file is left untouched (owner guard)"
    else fail "foreign-owned file was granted an ACL"; fi
else
    skip "owner guard" "user 'nobody' not present"
fi

# (B5) the owner-guard skip is REPORTED, not silent -- the half the CLI reads. Without the report, a claim over a tree
# owned by a third party closes with a clean ✓ while granting no path at all.
if ${foreign}; then
    guard_err="$(setsid "${HELPER}" "${proj}" < /dev/null 2>&1 >/dev/null || true)"
    # The code separates this report from the project-root one below, which reads alike.
    assert_msg MSG-K8M2 "${guard_err}" "a third-party-owned path is reported on stderr"
else
    skip "owner-guard reporting" "user 'nobody' not present"
fi

# (C) a path NOT under any allowed project is left untouched.
out="${TESTDIR}/outside"; mkdir -p "${out}"
setsid "${HELPER}" "${out}" < /dev/null > /dev/null 2>&1 || true
if ! dg "${out}"; then pass "a non-allowlisted path is left untouched"
else fail "non-allowlisted ${out} gained the project ACL"; fi

# (D) `--with-git`: the opt-in pass normalizes .git (group ACL + setgid + group ownership), while a secret-named path
# inside .git is still skipped (the secret/exclusion skips apply to the .git pass too).
setsid "${HELPER}" --with-git "${proj}" < /dev/null > /dev/null 2>&1 || true
if g "${proj}/.git/objects/o" && u "${proj}/.git/objects/o"; then pass "--with-git applies the group + operator ACL inside .git"
else fail "--with-git did not ACL .git contents"; fi
read -r gmode ggrp < <(stat -c '%a %G' "${proj}/.git" 2>/dev/null)
if [[ "${ggrp}" == "${SANDBOX_GROUP}" ]] && (( (0${gmode} & 02000) != 0 )); then
    pass "--with-git sets .git group ${SANDBOX_GROUP} + setgid"
else
    fail ".git not group/setgid normalized: ${gmode} ${ggrp}"
fi
if ! g "${proj}/.git/.env.local"; then pass "a secret-named path inside .git stays skipped under --with-git"
else fail "a secret inside .git was ACL'd under --with-git"; fi

# (D2) The share a `projects create` accepts: a project root carrying the clone area's inherited entries (a named group
# standing in for `ai-ops`, on the root's access and default ACL) over a `.git` the create stripped to its mode bits.
# `--with-git` gives `.git` the sandbox group's entry and does not carry the root's named group into it,
# so after the share an operator's access to another account's `.git` stays that owner's to grant.
if id nobody >/dev/null 2>&1; then
    share="${TESTDIR}/share"; third_group="$(id -gn nobody)"
    mkdir -p "${share}/.git/objects"; : > "${share}/.git/HEAD"; : > "${share}/.git/objects/o"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${share}"
    chmod 0750 "${share}"; chmod 2750 "${share}/.git" "${share}/.git/objects"
    chmod 0640 "${share}/.git/HEAD" "${share}/.git/objects/o"
    setfacl -m "g:${third_group}:rwx,d:g:${third_group}:rwx" "${share}"
    mk_allowlist "@ ${share}"
    third() { grep -qE "^(default:)?group:${third_group}:" <<<"$(getfacl -R -p "$1" 2>/dev/null)"; }
    if third "${share}" && ! third "${share}/.git"; then
        pass "control: the root carries the named group and the stripped .git does not"
    else
        fail "fixture: the root's named group or the .git strip is not as set"
    fi
    setsid "${HELPER}" --with-git "${share}" < /dev/null > /dev/null 2>&1 || true
    if grep -qE "^group:${SANDBOX_GROUP}:rw" <<<"$(getfacl -p "${share}/.git/HEAD" 2>/dev/null)"; then
        pass "the accepted share gives .git the sandbox group's entry"
    else
        fail "the accepted share did not give .git/HEAD the sandbox group's entry: $(getfacl -p "${share}/.git/HEAD" 2>/dev/null | tr '\n' ' ')"
    fi
    if ! third "${share}/.git"; then pass "and does not carry the root's named group into .git"
    else fail "the accepted share carried group:${third_group} into .git"; fi
else
    skip "the accepted share's named-group row" "user 'nobody' not present"
fi

# (E) the project ROOT owned by a third party: every path under it is then unreachable through it, so this is the whole
# outcome of the claim rather than one skipped path, and it says so.
p2="${TESTDIR}/proj2"
mkdir -p "${p2}/sub"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${p2}"
chmod -R 0770 "${p2}"
mk_allowlist "@ ${p2}"
if id nobody >/dev/null 2>&1; then
    chown nobody:nobody "${p2}"
    root_err="$(setsid "${HELPER}" "${p2}" < /dev/null 2>&1 >/dev/null || true)"
    assert_msg MSG-M6H3 "${root_err}" "a third-party-owned project root is reported as granting no access"
else
    skip "third-party project root" "user 'nobody' not present"
fi

# (F) The secret patterns are loaded AFTER the owner resolve. The loader builds its path from PROJECTS_HOME, so a load
# ahead of the resolve reads the built-in baseline and never the operator's own file -- a regression the secret case (B)
# cannot see, since a fixture cannot write the operator's real ~/.config. Read as source order in the installed helper;
# an anchor no longer found FAILS, since a refactor that moved either call is when this needs re-asserting.
resolve_line="$(grep -n -m1 -E '^ai_tools_operator__resolve_owner "' "${HELPER}" | cut -d: -f1 || true)"
load_line="$(grep -n -m1 -F 'ai_tools_secret_patterns__load' "${HELPER}" | cut -d: -f1 || true)"
if [[ -z "${resolve_line}" || -z "${load_line}" ]]; then
    fail "the owner resolve or the secret-pattern load is no longer where this reads it (resolve -> ${resolve_line:-none}, load -> ${load_line:-none})"
elif (( resolve_line < load_line )); then
    pass "the secret patterns are loaded after the owner resolve, so the operator's own file is read"
else
    fail "the secret patterns are loaded at line ${load_line}, ahead of the owner resolve at ${resolve_line} -- the walk reads the baseline, never the operator's file"
fi

# A secret-patterns file that is present and cannot be read refuses the grant before its first write (exit 3,
# under the library's code), where an absent file loads the baseline and grants. Driven through the loader's file hook
# at a directory, the one unreadable state root meets on any host; the tree is read back with no ACL.
proj2="${TESTDIR}/proj2"
mkdir -p "${proj2}"; : > "${proj2}/plain.txt"
mk_allowlist "@ ${proj}" "@ ${proj2}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${proj2}"
chmod 0750 "${proj2}"; chmod 0640 "${proj2}/plain.txt"
mkdir -p "${TESTDIR}/patterns-dir"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-dir" setsid "${HELPER}" "${proj2}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 3 )) && ! grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "${proj2}/plain.txt" 2>/dev/null)"; then
    pass "an unreadable secret-patterns file refuses the grant (exit 3) and leaves the tree without an ACL"
else
    fail "an unreadable secret-patterns file: rc=${rc} (want 3), ACL: $(getfacl -p "${proj2}/plain.txt" 2>/dev/null | tr '\n' ' ')"
fi
assert_msg MSG-S4T9 "${err}" "the refusal names the unreadable file under the library's code"

# A '!' line in the operator's secret-patterns exempts its path: a secret-named directory under one is walked
# and granted, and the same name beside it is skipped, the control. An exempt directory that is owner-only is still
# skipped, since a '!' line does not re-open a sealed path. A file refused for a '!' line refuses the grant
# before the first write.
ex="${TESTDIR}/exempt"
mkdir -p "${ex}/.env" "${ex}/fixtures/.env" "${ex}/sealed/.env"
: > "${ex}/fixtures/.env/key.txt"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ex}"
find "${ex}" -type d -exec chmod 0750 {} +; chmod 0640 "${ex}/fixtures/.env/key.txt"; chmod 0700 "${ex}/sealed/.env"
mk_allowlist "@ ${ex}"
printf '.env*\n!%s/fixtures\n!%s/sealed\n' "${ex}" "${ex}" > "${TESTDIR}/patterns-exempt"
AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-exempt" setsid "${HELPER}" "${ex}" < /dev/null > /dev/null 2>&1 || true
has_sandbox_entry() { grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }
if has_sandbox_entry "${ex}/fixtures/.env/key.txt" && ! has_sandbox_entry "${ex}/.env" \
        && ! has_sandbox_entry "${ex}/sealed/.env" && [[ "$(perm "${ex}/sealed/.env")" == 700 ]]; then
    pass "a secret-named path under a '!' line is granted, the one beside it and an owner-only exempt one are not"
else
    fail "the grant over '!' lines: fixtures/.env/key.txt $(getfacl -pc "${ex}/fixtures/.env/key.txt" 2>/dev/null | tr '\n' ' '), .env $(getfacl -pc "${ex}/.env" 2>/dev/null | tr '\n' ' '), sealed/.env $(perm "${ex}/sealed/.env")"
fi
ex2="${TESTDIR}/exempt-refused"; mkdir -p "${ex2}"; : > "${ex2}/plain.txt"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ex2}"; chmod 0750 "${ex2}"; chmod 0640 "${ex2}/plain.txt"
mk_allowlist "@ ${ex2}"
printf '.env*\n!fixtures\n' > "${TESTDIR}/patterns-relative"
rc=0
err="$(AI_TOOLS_SECRET_PATTERNS_FILE="${TESTDIR}/patterns-relative" setsid "${HELPER}" "${ex2}" < /dev/null 2>&1 >/dev/null)" || rc=$?
if (( rc == 3 )) && ! has_sandbox_entry "${ex2}/plain.txt"; then
    pass "a file refused for a relative '!' line refuses the grant (exit 3) and leaves the tree without an ACL"
else
    fail "a relative '!' line: rc=${rc} (want 3), ACL: $(getfacl -p "${ex2}/plain.txt" 2>/dev/null | tr '\n' ' ')"
fi
assert_msg MSG-R2N8 "${err}" "the refusal names the '!' line under the library's code"
mk_allowlist "@ ${proj}" "@ ${proj2}"

# ── A pinned path whose ancestor is a symlink ────────────────────────────────
# The state ai_tools_safe_paths__is_pinned_fd_at_path refuses (safe-paths.lib.sh), driven through _safe_setfacl read
# out of the installed helper as text, since the walk never emits it. The directory outside gains no ACL entry and keeps
# its group; the same function on a real path is the control that it still grants.
section "ai-tools-setfacl: a pinned path whose ancestor is a symlink"
pin_proj="${TESTDIR}/pin-proj"; pin_outside="${TESTDIR}/pin-outside"
mkdir -p "${pin_proj}/real" "${pin_outside}/inside"
ln -s "${pin_outside}" "${pin_proj}/link"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${pin_proj}" "${pin_outside}"
chmod 0750 "${pin_proj}" "${pin_proj}/real" "${pin_outside}" "${pin_outside}/inside"
read_functions safe_setfacl_text "${HELPER}" _safe_setfacl || { finish; exit 1; }
# drive_safe_setfacl <path> : _safe_setfacl from the installed helper, in a subshell holding the globals it reads.
drive_safe_setfacl() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/project-permissions.lib.sh
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"; GROUP="${SANDBOX_GROUP}"; SKIP_DRIFTED=false REMOVE_OTHER_BITS=false
        _AI_TOOLS_SETFACL__SANDBOX_GID="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)" _AI_TOOLS_SETFACL__OPERATORS_GROUP_ID=""
        ACL_SPEC=""
        ai_tools_project_permissions__build_acl_specification ACL_SPEC "${PROJECTS_USER}" "${GROUP}"
        eval "${safe_setfacl_text}"
        _safe_setfacl "$1"
    )
}
has_group_acl() { grep -q "^group:${SANDBOX_GROUP}:" <<<"$(getfacl -p "$1" 2>/dev/null)"; }
rc=0; drive_safe_setfacl "${pin_proj}/real" || rc=$?
if (( rc == 0 )) && has_group_acl "${pin_proj}/real"; then
    pass "control: the extracted function grants the ACL on a directory at its real path"
else
    fail "control: rc=${rc}, real carries '$(getfacl -p "${pin_proj}/real" 2>/dev/null | tr '\n' ' ')' -- the refusal below is not evidence"
fi
rc=0; drive_safe_setfacl "${pin_proj}/link/inside" || rc=$?
if (( rc != 0 )) && ! has_group_acl "${pin_outside}/inside" \
        && [[ "$(stat -c '%G' "${pin_outside}/inside")" == "${PROJECTS_GROUP}" ]]; then
    pass "a directory reached through a symlinked ancestor is refused and left as it was"
else
    fail "symlinked ancestor: rc=${rc}, the directory outside is $(stat -c '%G' "${pin_outside}/inside") with '$(getfacl -p "${pin_outside}/inside" 2>/dev/null | tr '\n' ' ')' (want a refusal, ${PROJECTS_GROUP}, no entry)"
fi

# ── A registry the grammar refuses: the target is left as it was ─────────────────────────
# The loader refuses a registry holding a line its grammar does not recognise, so the owner resolver does not cover any
# path and this helper acts on none; the same tree under the valid registry is the control that the case can act at all.
# The control runs second, so the refused run is read on the untouched tree.
ir="${TESTDIR}/invalid-registry"; mkdir -p "${ir}/sub"; chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ir}"
chmod 0770 "${ir}" "${ir}/sub"
mk_allowlist "@ ${ir}" "@ relative/entry"
setsid "${HELPER}" "${ir}" < /dev/null > /dev/null 2>&1 || true
if ! has_group_acl "${ir}/sub"; then
    pass "a registry holding a refused line: no ACL entry is written"
else
    fail "a registry holding a refused line: ${ir}/sub carries the group entry"
fi
mk_allowlist "@ ${ir}"
setsid "${HELPER}" "${ir}" < /dev/null > /dev/null 2>&1 || true
if has_group_acl "${ir}/sub"; then
    pass "control: the same tree under the valid registry takes the group entry"
else
    fail "control: ${ir}/sub carries no group entry -- the refusal above is not evidence"
fi

# ── The mask per path: what the owner has, not the execute or write a path inherited ───────────────────────────
# A file created under a default ACL inherits the named and group:: entries with x, held at r-- by the mask its mode
# set; a `setfacl -m` of `rwX` would resolve X to x and recalculate the mask to rwx, so a 0640 file would end 0670
# and executable to every group-class entry, and a 0444 file would end writable to it. The helper writes both named
# entries rwx and gives each path its mask explicitly from the owner's permissions, as a file created later
# under the default ACL carries it, and leaves a directory's sticky bit. Each fixture is asserted on the mode, the mask
# and both named entries in effect, under a parent that carried a default ACL when the file was created and under one
# that did not. The owner's chmod of the group execute bit then decides, which is what the operator page states.
section "ai-tools-setfacl: the mask a path gets"
ps="${TESTDIR}/mask-per-path"
mkdir -p "${ps}/inherited" "${ps}/plain/dir" "${ps}/plain/rodir" "${ps}/plain/sticky"
chmod 0750 "${ps}" "${ps}/inherited" "${ps}/plain" "${ps}/plain/dir"
chmod 0770 "${ps}/plain/sticky"; chmod +t "${ps}/plain/sticky"
setfacl -m "d:group::rwx,d:user:${PROJECTS_USER}:rwx,d:group:${SANDBOX_GROUP}:rwx,d:other::---" "${ps}/inherited"
: > "${ps}/inherited/data"; : > "${ps}/plain/data"; : > "${ps}/plain/tool"; : > "${ps}/plain/readonly"
: > "${ps}/inherited/readonly"
chmod 0640 "${ps}/inherited/data" "${ps}/plain/data"; chmod 0750 "${ps}/plain/tool"
chmod 0444 "${ps}/plain/readonly" "${ps}/inherited/readonly"; chmod 0550 "${ps}/plain/rodir"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ps}"
if grep -qx "group::rwx[[:space:]]*#effective:r--" <<<"$(getfacl -p "${ps}/inherited/data" 2>/dev/null)"; then
    pass "fixture: the file under the default ACL inherits group::rwx under a r-- mask"
else
    fail "fixture: ${ps}/inherited/data did not inherit group::rwx under a r-- mask -- the cases below are not evidence: $(getfacl -p "${ps}/inherited/data" 2>/dev/null | tr '\n' ' ')"
fi
mk_allowlist "@ ${ps}"
setsid "${HELPER}" "${ps}" < /dev/null > /dev/null 2>&1 || true
# assert_acl_mask_and_entries <what> <path> <want-mode> <want-effective>: the mode, the mask, and both named entries
# written rwx and granting <want-effective> in effect.
assert_acl_mask_and_entries() {
    local acl entry missing=""
    acl="$(getfacl -p -c "$2" 2>/dev/null)"
    for entry in "user:${PROJECTS_USER}" "group:${SANDBOX_GROUP}"; do
        if [[ "$4" == rwx ]]; then
            grep -qx -- "${entry}:rwx" <<< "${acl}" || missing+=" ${entry}:rwx"
        else
            grep -qx -- "${entry}:rwx[[:space:]]*#effective:$4" <<< "${acl}" || missing+=" ${entry}:rwx (effective $4)"
        fi
    done
    grep -qx -- "mask::$4" <<< "${acl}" || missing+=" mask::$4"
    if [[ -z "${missing}" && "$(stat -c '%A' "$2")" == "$3" ]]; then
        pass "$1: $3, both named entries rwx, $4 in effect"
    else
        fail "$1: $(stat -c '%A' "$2"), missing${missing:- none} in '$(tr '\n' ' ' <<< "${acl}")' (want $3, $4)"
    fi
}
assert_acl_mask_and_entries "a 0640 file created under a default ACL" "${ps}/inherited/data" -rw-rw---- rw-
assert_acl_mask_and_entries "a 0640 file created without a default ACL" "${ps}/plain/data" -rw-rw---- rw-
assert_acl_mask_and_entries "a 0750 file" "${ps}/plain/tool" -rwxrwx--- rwx
assert_acl_mask_and_entries "a directory" "${ps}/plain/dir" drwxrws--- rwx
# The mask copies the owner's permissions, so a path the owner cannot write stays unwritable to the agent in place.
assert_acl_mask_and_entries "a 0444 file" "${ps}/plain/readonly" -r--r----- r--
assert_acl_mask_and_entries "a 0444 file created under a default ACL" "${ps}/inherited/readonly" -r--r----- r--
assert_acl_mask_and_entries "a 0550 directory" "${ps}/plain/rodir" dr-xr-s--- r-x
assert_acl_mask_and_entries "a sticky 0770 directory, its sticky bit kept" "${ps}/plain/sticky" drwxrws--T rwx
chmod g+x "${ps}/plain/data"; chmod g-x "${ps}/plain/tool"
assert_acl_mask_and_entries "the owner's chmod g+x on a claimed data file" "${ps}/plain/data" -rw-rwx--- rwx
assert_acl_mask_and_entries "the owner's chmod g-x on a claimed script" "${ps}/plain/tool" -rwxrw---- rw-
# A walk sets each file's mask from the owner bit again: a group execute bit without the owner's goes, and one taken
# from a script the owner runs comes back.
setsid "${HELPER}" "${ps}" < /dev/null > /dev/null 2>&1 || true
assert_acl_mask_and_entries "a later walk over the chmod g+x data file" "${ps}/plain/data" -rw-rw---- rw-
assert_acl_mask_and_entries "a later walk over the chmod g-x script" "${ps}/plain/tool" -rwxrwx--- rwx

# ── A declined group repair: `--skip-drifted` ────────────────────────────────
# A claimed tree holding a file and a directory moved in with the operator's own group and group bits, beside a file
# already in the sandbox group. Under `--skip-drifted` the walk leaves each drifted path with its group
# and without an entry, reports how many it left, and still writes the project ACL on the file beside them; the walk
# without the flag over a copy of the tree is the control that the fixture is drift the walk repairs.
section "ai-tools-setfacl: --skip-drifted leaves a declined group repair alone"
skip_tree() {  # skip_tree <dir>: the claimed tree with its two moved-in paths
    mkdir -p "$1/moved-dir"; : > "$1/shared"; : > "$1/moved-in"; : > "$1/moved-dir/inside"
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "$1"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1/moved-in" "$1/moved-dir" "$1/moved-dir/inside"
    chmod 2770 "$1"; chmod 0750 "$1/moved-dir"; chmod 0660 "$1/shared"; chmod 0640 "$1/moved-in" "$1/moved-dir/inside"
}
sd="${TESTDIR}/skip-drifted"; sd_control="${TESTDIR}/skip-drifted-control"
skip_tree "${sd}"; skip_tree "${sd_control}"
mk_allowlist "@ ${sd}" "@ ${sd_control}"
setsid "${HELPER}" "${sd_control}" < /dev/null > /dev/null 2>&1 || true
if [[ "$(stat -c '%G' "${sd_control}/moved-in")" == "${SANDBOX_GROUP}" ]] && g "${sd_control}/moved-in"; then
    pass "control: the walk without --skip-drifted moves the drifted file to ${SANDBOX_GROUP} with the project ACL"
else
    fail "control: the walk without --skip-drifted did not repair the drifted file -- the cases below are not evidence: $(stat -c '%G %a' "${sd_control}/moved-in")"
fi
sd_err="$(setsid "${HELPER}" --skip-drifted "${sd}" < /dev/null 2>&1 >/dev/null || true)"
for sd_path in "${sd}/moved-in" "${sd}/moved-dir" "${sd}/moved-dir/inside"; do
    if [[ "$(stat -c '%G' "${sd_path}")" == "${PROJECTS_GROUP}" ]] && ! g "${sd_path}" && ! u "${sd_path}" \
            && ! dg "${sd_path}"; then
        pass "--skip-drifted leaves ${sd_path#"${sd}"/} in its group without an entry"
    else
        fail "--skip-drifted changed ${sd_path#"${sd}"/}: $(stat -c '%G %a' "${sd_path}") $(getfacl -p "${sd_path}" 2>/dev/null | tr '\n' ' ')"
    fi
done
if g "${sd}/shared" && u "${sd}/shared"; then
    pass "--skip-drifted still writes the project ACL on the file beside them"
else
    fail "--skip-drifted left the file in the sandbox group without the project ACL: $(getfacl -p "${sd}/shared" 2>/dev/null | tr '\n' ' ')"
fi
assert_msg MSG-X6T6 "${sd_err}" "the paths --skip-drifted left are reported"
if grep -q "left 3 path(s)" <<< "${sd_err}"; then pass "the report counts the three drifted paths"
else fail "the report does not count three paths: $(tr '\n' ' ' <<< "${sd_err}")"; fi

# ── The project's `.git` with the VCS skip list cleared ──────────────────────────────────
# `SKIP_VCS_DIRS=[]` takes `.git` off the skip list, which leaves the main walk the one thing between it and the project
# ACL, so the walk prunes it by name: `.git` and the file inside keep their group and carry no entry, while the file
# beside it takes the ACL (the control that the walk ran) and so does a file in a `.git` nested deeper,
# which only the cleared list lets the walk reach (the control that the override took effect). `--with-git` is the route
# that shares the project's `.git`, and the control that the fixture's `.git` is reachable.
section "ai-tools-setfacl: the project's .git with SKIP_VCS_DIRS cleared"
vcs="${TESTDIR}/vcs-cleared"
mkdir -p "${vcs}/.git/objects" "${vcs}/sub/.git"
: > "${vcs}/README.md"; : > "${vcs}/.git/objects/o"; : > "${vcs}/sub/.git/HEAD"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${vcs}"
chmod 0750 "${vcs}" "${vcs}/.git" "${vcs}/.git/objects" "${vcs}/sub" "${vcs}/sub/.git"
chmod 0640 "${vcs}/README.md" "${vcs}/.git/objects/o" "${vcs}/sub/.git/HEAD"
mk_allowlist "@ ${vcs}"
printf 'SKIP_VCS_DIRS=[]\n' >> "${TESTDIR}/operator.conf"
setsid "${HELPER}" "${vcs}" < /dev/null > /dev/null 2>&1 || true
if g "${vcs}/README.md" && g "${vcs}/sub/.git/HEAD"; then
    pass "control: the walk under the cleared VCS list gives the file beside .git, and one in a nested .git, the ACL"
else
    fail "control: README.md or sub/.git/HEAD carries no group entry -- the walk or the override did not take, so the case below is not evidence"
fi
if ! g "${vcs}/.git" && ! g "${vcs}/.git/objects/o" && ! u "${vcs}/.git/objects/o" \
        && [[ "$(stat -c '%G' "${vcs}/.git")" == "${PROJECTS_GROUP}" ]]; then
    pass "with SKIP_VCS_DIRS cleared, the walk leaves .git in its group and without an entry"
else
    fail "the walk under a cleared VCS list reached .git: $(stat -c '%G %a' "${vcs}/.git") $(getfacl -p "${vcs}/.git/objects/o" 2>/dev/null | tr '\n' ' ')"
fi
setsid "${HELPER}" --with-git "${vcs}" < /dev/null > /dev/null 2>&1 || true
if g "${vcs}/.git/objects/o"; then pass "control: --with-git shares the same .git"
else fail "control: --with-git did not share the fixture's .git -- the refusal above is not evidence"; fi

# A worktree's or a submodule's `.git` is a regular file pointing at the git directory elsewhere, and the main walk
# grants it like any other file: the agent's git reads it to find the repository. The name guard leaves the `.git`
# directory to `--with-git` and not the pointer, under the default skip list, which skips `.git` only as a directory.
section "ai-tools-setfacl: a worktree's .git pointer file takes the project ACL"
wt="${TESTDIR}/worktree"
mkdir -p "${wt}"; printf 'gitdir: /elsewhere/.git/worktrees/wt\n' > "${wt}/.git"; : > "${wt}/README.md"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wt}"
chmod 0750 "${wt}"; chmod 0640 "${wt}/.git" "${wt}/README.md"
mk_allowlist "@ ${wt}"
setsid "${HELPER}" "${wt}" < /dev/null > /dev/null 2>&1 || true
if g "${wt}/README.md" && [[ -f "${wt}/.git" && ! -L "${wt}/.git" ]]; then
    pass "control: the walk ran over the worktree, whose .git is a regular file"
else
    fail "control: the worktree walk did not run or its .git is not a file -- the case below is not evidence"
fi
if g "${wt}/.git" && u "${wt}/.git"; then
    pass "the worktree's .git pointer file carries the group and operator entries"
else
    fail "the worktree's .git pointer was left without the project ACL: $(getfacl -p "${wt}/.git" 2>/dev/null | tr '\n' ' ')"
fi


# ── Another account's entry the walk's mask would bring into effect ──────────────────────────────────────────────────
# The cases the claim was driven over, run without a scan ahead of the helper: four paths whose ACL holds an entry
# for uid or gid 65533 that the path's mask holds back, beside the controls. A case keeps its owner, its group, its
# named entries and its mask, and loses its bits for other accounts; a file under a left directory is not written;
# a control is written as any path is; and `--with-git` leaves such a path under `.git` while it shares the file beside
# it. The tree is built under a parent without a default ACL, so each ACL holds the entries its case set
# and no inherited one.
section "ai-tools-setfacl: a path whose ACL holds another account's masked entry"
me="${TESTDIR}/masked-entry"
mkdir -p "${me}/.git"
make_masked_path() {  # make_masked_path <name> <file|dir> <mode> [<entry>]
    local path="${me}/$1"
    if [[ "$2" == dir ]]; then mkdir -p -- "${path}"; else printf 'fixture %s\n' "$1" > "${path}"; fi
    [[ -z "${4:-}" ]] || setfacl -m "$4" -- "${path}"
    chmod "$3" -- "${path}"
}
make_masked_path masked-user-file      file 0640 "user:65533:rw-"
make_masked_path masked-group-file     file 0640 "group:65533:rw-"
make_masked_path masked-whole-file     file 0604 "user:65533:rw-"
make_masked_path masked-user-dir       dir  0750 "user:65533:rwx"
make_masked_path masked-user-dir/inner file 0640
make_masked_path control-plain-file    file 0640
make_masked_path control-unmasked-file file 0660 "user:65533:rw-"
make_masked_path control-read-entry    file 0640 "user:65533:r--"
make_masked_path control-owner-only    file 0600 "user:65533:rw-"
make_masked_path .git/masked-git-file  file 0640 "user:65533:rw-"
make_masked_path .git/plain-git-file   file 0640
chmod 0750 "${me}" "${me}/.git"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${me}"
# kept_state <path>: the owner, the group, the named entries and the mask, the state a left path keeps.
kept_state() {
    local acl
    acl="$(getfacl -p -n --omit-header --no-effective -- "$1" 2>/dev/null)"
    printf '%s %s' "$(stat -c '%U:%G' -- "$1")" "$(command grep -E '^(default:)?(user:[0-9]+|group:[0-9]+|mask:)' <<< "${acl}" | tr '\n' ' ')"
}
declare -A masked_before=()
for me_case in masked-user-file masked-group-file masked-whole-file masked-user-dir masked-user-dir/inner \
        control-owner-only .git/masked-git-file; do
    masked_before["${me_case}"]="$(kept_state "${me}/${me_case}")"
done
if command grep -qx "user:65533:rw-[[:space:]]*#effective:r--" <<<"$(getfacl -p -n "${me}/masked-user-file" 2>/dev/null)"; then
    pass "fixture: the 0640 file holds uid 65533's rw- entry at r-- in effect"
else
    fail "fixture: ${me}/masked-user-file does not hold a masked entry -- the cases below are not evidence: $(getfacl -p -n "${me}/masked-user-file" 2>/dev/null | tr '\n' ' ')"
fi
mk_allowlist "@ ${me}"
me_err="$(setsid "${HELPER}" --with-git "${me}" < /dev/null 2>&1 >/dev/null || true)"
for me_case in masked-user-file masked-group-file masked-whole-file masked-user-dir; do
    if [[ "$(kept_state "${me}/${me_case}")" == "${masked_before[${me_case}]}" ]] \
            && (( (8#$(stat -c '%a' "${me}/${me_case}") & 07) == 0 )) && ! g "${me}/${me_case}"; then
        pass "${me_case} keeps its owner, group, named entries and mask, and its bits for other accounts are ---"
    else
        fail "${me_case} was written: $(stat -c '%a' "${me}/${me_case}") $(kept_state "${me}/${me_case}") (before ${masked_before[${me_case}]})"
    fi
done
if [[ "$(stat -c '%a' "${me}/masked-whole-file")" == 600 ]]; then
    pass "the 0604 file reads 600: its bits for other accounts went and its owner's stayed"
else
    fail "the 0604 file reads $(stat -c '%a' "${me}/masked-whole-file"), want 600"
fi
if [[ "$(kept_state "${me}/masked-user-dir/inner")" == "${masked_before[masked-user-dir/inner]}" ]] \
        && ! g "${me}/masked-user-dir/inner" && [[ "$(stat -c '%a' "${me}/masked-user-dir/inner")" == 640 ]]; then
    pass "a file under the left directory is not written"
else
    fail "a file under the left directory was written: $(stat -c '%a' "${me}/masked-user-dir/inner") $(kept_state "${me}/masked-user-dir/inner")"
fi
for me_case in control-plain-file control-unmasked-file control-read-entry; do
    if g "${me}/${me_case}" && u "${me}/${me_case}"; then
        pass "control: ${me_case} takes the project ACL"
    else
        fail "control: ${me_case} was left without the project ACL: $(getfacl -p "${me}/${me_case}" 2>/dev/null | tr '\n' ' ')"
    fi
done
if [[ "$(kept_state "${me}/control-owner-only")" == "${masked_before[control-owner-only]}" ]] \
        && [[ "$(stat -c '%a' "${me}/control-owner-only")" == 600 ]]; then
    pass "control: the owner-only file is left as the owner-only guard leaves it"
else
    fail "control: the owner-only file changed: $(stat -c '%a' "${me}/control-owner-only") $(kept_state "${me}/control-owner-only")"
fi
if [[ "$(kept_state "${me}/.git/masked-git-file")" == "${masked_before[.git/masked-git-file]}" ]] \
        && ! g "${me}/.git/masked-git-file" && g "${me}/.git/plain-git-file"; then
    pass "--with-git leaves the masked file under .git and shares the file beside it"
else
    fail "--with-git over .git: masked $(kept_state "${me}/.git/masked-git-file"), plain carries the group entry: $(g "${me}/.git/plain-git-file" && echo yes || echo no)"
fi
assert_msg MSG-W9K4 "${me_err}" "the paths left for another account's entry are reported"
if command grep -q "^ai-tools-setfacl: skipped ACL grants on 4 paths --" <<< "${me_err}" \
        && command grep -q "^ai-tools-setfacl: skipped ACL grants on 1 path under .git --" <<< "${me_err}"; then
    pass "the report counts four paths in the tree and one under .git"
else
    fail "the report does not count 4 and 1: $(_san "${me_err}")"
fi

# The operators group's entry, which the layout grants on the clone area: the walk passes over it on a path
# under that area alone (ai_tools_project_permissions__get_exempt_group_id). The same masked entry is left in a project
# outside the area, walked in a project inside it, and a third account's masked entry inside it is left there too. Each
# fixture's entry is read back masked before the walk, so a fixture that did not take its entry cannot read as a walked
# path.
section "ai-tools-setfacl: the operators group's entry, outside and inside the clone area"
ops_area=/var/opt/ai-tools/sandbox-projects
if ! getent group ai-ops >/dev/null 2>&1; then
    skip "the operators group's entry" "no ai-ops group on this host"
elif [[ ! -d "${ops_area}" ]]; then
    skip "the operators group's entry" "no clone area at ${ops_area}"
else
    ops_outside="${TESTDIR}/ops-outside" ops_inside=""
    mkdir -p "${ops_outside}"
    mk_fixture_dir ops_inside "${ops_area}" setfacl-area
    # ops_fixture <root> <file> <entry>: a 0640 file holding <entry> under a mask of r--, in a 0750 project root.
    ops_fixture() {
        printf 'fixture\n' > "$1/$2"
        setfacl -n -m "$3,mask::r--" -- "$1/$2"; chmod 0640 -- "$1/$2"
    }
    ops_fixture "${ops_outside}" ops-file "group:ai-ops:rw-"
    ops_fixture "${ops_inside}" ops-file "group:ai-ops:rw-"
    ops_fixture "${ops_inside}" third-file "user:65533:rw-"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ops_outside}" "${ops_inside}"
    chmod 0750 "${ops_outside}" "${ops_inside}"
    ops_gid="$(getent group ai-ops | cut -d: -f3)"
    # ops_masked <path> <entry>: <entry>, numeric, holds rw- with r-- in effect.
    ops_masked() { command grep -qE "^$2:rw-[[:space:]]+#effective:r--" <<<"$(getfacl -p -n -- "$1" 2>/dev/null)"; }
    if ops_masked "${ops_outside}/ops-file" "group:${ops_gid}" && ops_masked "${ops_inside}/ops-file" "group:${ops_gid}" \
            && ops_masked "${ops_inside}/third-file" user:65533; then
        pass "fixture: each file holds its entry at rw- with r-- in effect"
        mk_allowlist "@ ${ops_outside}" "@ ${ops_inside}"
        setsid "${HELPER}" "${ops_outside}" < /dev/null > /dev/null 2>&1 || true
        setsid "${HELPER}" "${ops_inside}" < /dev/null > /dev/null 2>&1 || true
        if ! g "${ops_outside}/ops-file" && ops_masked "${ops_outside}/ops-file" "group:${ops_gid}"; then
            pass "outside the clone area, the operators group's masked entry leaves the file as it is"
        else
            fail "outside the clone area the file was written: $(getfacl -p -- "${ops_outside}/ops-file" 2>/dev/null | tr '\n' ' ')"
        fi
        if g "${ops_inside}/ops-file" && command grep -q "^group:ai-ops:rw-" <<<"$(getfacl -p -- "${ops_inside}/ops-file" 2>/dev/null)"; then
            pass "inside the clone area, the file whose masked entry is the operators group's takes the project ACL"
        else
            fail "inside the clone area the operators group's file was left: $(getfacl -p -- "${ops_inside}/ops-file" 2>/dev/null | tr '\n' ' ')"
        fi
        if ! g "${ops_inside}/third-file" && ops_masked "${ops_inside}/third-file" user:65533; then
            pass "inside the clone area, a third account's masked entry still leaves the file"
        else
            fail "inside the clone area the third account's file was written: $(getfacl -p -- "${ops_inside}/third-file" 2>/dev/null | tr '\n' ' ')"
        fi
    else
        fail "fixture: a file does not hold its masked entry -- the cases are not evidence"
    fi
fi

# A project root the reading names takes the tree with it, and the `--with-git` pass with it: no path under the root is
# written, `.git`'s included. The same tree with the root's entry removed is the control that the walk writes it.
mr="${TESTDIR}/masked-root"
mkdir -p "${mr}/sub" "${mr}/.git"; : > "${mr}/sub/file"; : > "${mr}/.git/file"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${mr}"
chmod 0750 "${mr}" "${mr}/sub" "${mr}/.git"; chmod 0640 "${mr}/sub/file" "${mr}/.git/file"
setfacl -n -m "user:65533:rwx,mask::r-x" "${mr}"
mk_allowlist "@ ${mr}"
mr_rc=0
mr_err="$(setsid "${HELPER}" --with-git "${mr}" < /dev/null 2>&1 >/dev/null)" || mr_rc=$?
if ! g "${mr}" && ! g "${mr}/sub" && ! g "${mr}/sub/file" && ! g "${mr}/.git/file" \
        && [[ "$(stat -c '%G' "${mr}/.git/file")" == "${PROJECTS_GROUP}" ]]; then
    pass "a project root the reading names: no path under it is written, .git's included"
else
    fail "a project root the reading names: a path under it carries the group entry: $(getfacl -p -R "${mr}" 2>/dev/null | command grep -c "^group:${SANDBOX_GROUP}:")"
fi
assert_msg MSG-W9K4 "${mr_err}" "the project root left for another account's entry is reported"
if (( mr_rc == 4 )); then
    pass "a project root left for another account's entry exits 4"
else
    fail "a project root left for another account's entry exited ${mr_rc}, want 4"
fi
setfacl -x "user:65533" "${mr}"
mr_rc=0; setsid "${HELPER}" --with-git "${mr}" < /dev/null > /dev/null 2>&1 || mr_rc=$?
if g "${mr}/sub/file" && g "${mr}/.git/file" && (( mr_rc == 0 )); then
    pass "control: the same tree with the root's entry removed takes the project ACL, .git's included, and exits 0"
else
    fail "control: the tree without the root's entry was not written, or exited ${mr_rc} -- the case above is not evidence"
fi

# An ACL that does not read: the path is left with its bits for other accounts removed, under a status of its own.
# The installed helper's fixed PATH keeps a stub from it, so _safe_setfacl is read out of it as text and run
# with getfacl a function that fails; the same function with the real getfacl over a plain file is the control.
# The count the walk keeps under that status is printed by the walk's report, read out the same way.
section "ai-tools-setfacl: a path whose ACL does not read"
mu="${TESTDIR}/masked-unread"
mkdir -p "${mu}"; : > "${mu}/file"; : > "${mu}/plain"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${mu}"; chmod 0750 "${mu}"; chmod 0644 "${mu}/file" "${mu}/plain"
# drive_unread_acl <path> <getfacl-fails:true|false> : _safe_setfacl in a subshell holding the globals it reads.
drive_unread_acl() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/project-permissions.lib.sh
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"; GROUP="${SANDBOX_GROUP}"; SKIP_DRIFTED=false REMOVE_OTHER_BITS=false
        _AI_TOOLS_SETFACL__SANDBOX_GID="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)" _AI_TOOLS_SETFACL__OPERATORS_GROUP_ID=""
        ACL_SPEC=""
        ai_tools_project_permissions__build_acl_specification ACL_SPEC "${PROJECTS_USER}" "${GROUP}"
        if [[ "$2" == true ]]; then getfacl() { return 1; }; fi
        eval "${safe_setfacl_text}"
        _safe_setfacl "$1"
    )
}
rc=0; drive_unread_acl "${mu}/plain" false || rc=$?
if (( rc == 0 )) && g "${mu}/plain"; then
    pass "control: the extracted function grants a plain file with the real getfacl"
else
    fail "control: rc=${rc}, the plain file carries no group entry -- the case below is not evidence"
fi
rc=0; drive_unread_acl "${mu}/file" true || rc=$?
if (( rc == 7 )) && ! g "${mu}/file" && [[ "$(stat -c '%a %G' "${mu}/file")" == "640 ${PROJECTS_GROUP}" ]]; then
    pass "an ACL that does not read: the file is left in its group without an entry, 644 to 640, status 7"
else
    fail "an ACL that does not read: rc=${rc}, $(stat -c '%a %G' "${mu}/file") $(getfacl -p "${mu}/file" 2>/dev/null | tr '\n' ' ')"
fi
read_functions left_paths_text "${HELPER}" warn _ai_tools_setfacl__report_left_paths || { finish; exit 1; }
mu_report="$(
    # shellcheck disable=SC2034  # the extracted report reads it
    canonical="${mu}"
    # shellcheck source=/dev/null
    source /usr/local/lib/ai-tools/log.lib.sh 2>/dev/null || ai_tools_log__coded() { :; }
    eval "${left_paths_text}"
    _ai_tools_setfacl__report_left_paths "" 0 2 0 1 2>&1
)"
assert_msg MSG-E5K8 "${mu_report}" "the paths whose ACL did not read are reported under their own code"
if command grep -q "skipped ACL grants on 2 paths -- their ACLs could not be verified.*from 1 of these paths" <<< "${mu_report}" \
        && ! command grep -qx MSG-W9K4 <<< "${mu_report}"; then
    pass "the report counts them apart from the paths left for an entry, with the one whose bits stayed"
else
    fail "the unread report: $(_san "${mu_report}")"
fi

# The removal mode: the walk reads every path and takes the permissions for others off the paths it leaves, and writes
# nothing else. The tree holds a left file and a left directory with permissions for others, a file under the left
# directory, a plain file, and an owner-only directory carrying the sandbox residue; the grant walk over the same tree
# is the control that the plain file and the residue are ones a write would change. A chmod that fails is driven
# through the extracted pinned-descriptor function, since root's chmod does not fail on a fixture.
section "ai-tools-setfacl: --remove-other-bits takes the permissions for others off the paths it leaves, and writes nothing else"
rb_make() {  # rb_make <dir>: the removal mode's fixture tree
    mkdir -p "$1/left-dir" "$1/oo"
    printf 'x\n' > "$1/left-file"; printf 'y\n' > "$1/plain"; printf 'z\n' > "$1/left-dir/inner"
    chmod 0644 "$1/left-file" "$1/plain" "$1/left-dir/inner"; chmod 0755 "$1/left-dir"; chmod 0750 "$1"
    setfacl -n -m "u:65533:rw-,m::r--" "$1/left-file"
    setfacl -n -m "u:65533:rwx,m::r-x" "$1/left-dir"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"
    chgrp "${SANDBOX_GROUP}" "$1/oo"; setfacl -m "d:g:${SANDBOX_GROUP}:rwx" "$1/oo"; chmod 2700 "$1/oo"
}
rb="${TESTDIR}/removal" rb_control="${TESTDIR}/removal-control"
rb_make "${rb}"; rb_make "${rb_control}"
declare -A rb_before=()
for rb_case in left-file left-dir; do rb_before["${rb_case}"]="$(kept_state "${rb}/${rb_case}")"; done
if [[ "$(stat -c '%a' "${rb}/oo")" == 2700 ]] && dg "${rb}/oo" && [[ "$(stat -c '%a' "${rb}/left-file")" == 644 ]]; then
    pass "fixture: the owner-only directory carries the setgid bit and a default entry, the left file is 644"
else
    fail "fixture: $(stat -c '%a' "${rb}/oo") $(stat -c '%a' "${rb}/left-file") -- the cases below are not evidence"
fi
mk_allowlist "@ ${rb}" "@ ${rb_control}"
rb_rc=0
rb_out="$(setsid "${HELPER}" --remove-other-bits "${rb}" < /dev/null 2>"${TESTDIR}/removal.err")" || rb_rc=$?
if (( rb_rc == 0 )) && [[ "${rb_out}" == "removed 2" ]]; then
    pass "the removal exits 0 and prints the count of paths it changed"
else
    fail "the removal: rc=${rb_rc}, stdout '$(_san "${rb_out}")', stderr $(_san "$(cat "${TESTDIR}/removal.err")")"
fi
if [[ "$(stat -c '%a' "${rb}/left-file")" == 640 && "$(stat -c '%a' "${rb}/left-dir")" == 750 ]] \
        && [[ "$(kept_state "${rb}/left-file")" == "${rb_before[left-file]}" ]] \
        && [[ "$(kept_state "${rb}/left-dir")" == "${rb_before[left-dir]}" ]]; then
    pass "the left paths lose their permissions for others and keep their owner, group, named entries and mask"
else
    fail "the left paths: $(stat -c '%a' "${rb}/left-file") $(kept_state "${rb}/left-file"), $(stat -c '%a' "${rb}/left-dir") $(kept_state "${rb}/left-dir")"
fi
if [[ "$(stat -c '%a' "${rb}/plain")" == 644 && "$(stat -c '%a' "${rb}/left-dir/inner")" == 644 ]] \
        && ! g "${rb}/plain" && ! g "${rb}/left-dir/inner"; then
    pass "a plain file and a file under the left directory are not written"
else
    fail "a path the removal does not leave was written: plain $(stat -c '%a' "${rb}/plain"), inner $(stat -c '%a' "${rb}/left-dir/inner")"
fi
if [[ "$(stat -c '%a' "${rb}/oo")" == 2700 ]] && dg "${rb}/oo"; then
    pass "an owner-only directory keeps its residue in this mode"
else
    fail "the owner-only directory's residue was stripped: $(stat -c '%a' "${rb}/oo") $(getfacl -p "${rb}/oo" 2>/dev/null | tr '\n' ' ')"
fi
setsid "${HELPER}" "${rb_control}" < /dev/null > /dev/null 2>&1 || true
if g "${rb_control}/plain" && ! dg "${rb_control}/oo" && [[ "$(stat -c '%a' "${rb_control}/oo")" == 700 ]]; then
    pass "control: the grant walk over the same tree grants the plain file and strips the residue"
else
    fail "control: the grant walk left plain $(getfacl -p "${rb_control}/plain" 2>/dev/null | tr '\n' ' ') and oo $(stat -c '%a' "${rb_control}/oo")"
fi
rb_rc=0
rb_err="$(setsid "${HELPER}" --remove-other-bits --with-git "${rb_control}" < /dev/null 2>&1 >/dev/null)" || rb_rc=$?
assert_msg MSG-U8F9 "${rb_err}" "the removal mode beside --with-git is refused"
if (( rb_rc == 2 )) && [[ "$(stat -c '%a' "${rb_control}/left-file")" == 640 ]]; then
    pass "that refusal exits 2"
else
    fail "the refused combination: rc=${rb_rc}"
fi
# drive_removal_fd <path> : _safe_setfacl under the removal mode, with chmod failing on o-rwx; prints its status
# and whether it kept the permissions for others.
drive_removal_fd() {
    # shellcheck disable=SC2034  # the extracted function reads the globals set here
    (
        set -euo pipefail
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/safe-paths.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/owner-only.lib.sh
        # shellcheck source=/dev/null
        source /usr/local/lib/ai-tools/project-permissions.lib.sh
        SANDBOX_UID="$(id -u "${SANDBOX_USER}")"; GROUP="${SANDBOX_GROUP}"; SKIP_DRIFTED=false REMOVE_OTHER_BITS=true
        _AI_TOOLS_SETFACL__SANDBOX_GID="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)" _AI_TOOLS_SETFACL__OPERATORS_GROUP_ID=""
        ACL_SPEC=""
        ai_tools_project_permissions__build_acl_specification ACL_SPEC "${PROJECTS_USER}" "${GROUP}"
        chmod() { [[ "${2:-}" != o-rwx ]] || return 1; command chmod "$@"; }
        eval "${safe_setfacl_text}"
        rc=0; _safe_setfacl "$1" || rc=$?
        printf 'rc=%s kept=%s removed=%s\n' "${rc}" "${_AI_TOOLS_SETFACL__OTHER_BITS_KEPT}" \
            "${_AI_TOOLS_SETFACL__OTHER_BITS_REMOVED}"
    )
}
rb_make "${TESTDIR}/removal-fd"
rb_out="$(drive_removal_fd "${TESTDIR}/removal-fd/left-file")"
if [[ "${rb_out}" == "rc=6 kept=true removed=false" && "$(stat -c '%a' "${TESTDIR}/removal-fd/left-file")" == 644 ]]; then
    pass "a chmod that fails keeps the permissions for others and says so, the walk's cause to exit 1"
else
    fail "a chmod that fails under the removal mode: '$(_san "${rb_out}")', $(stat -c '%a' "${TESTDIR}/removal-fd/left-file")"
fi
rb_out="$(drive_removal_fd "${TESTDIR}/removal-fd/plain")"
if [[ "${rb_out}" == "rc=8 kept=false removed=false" ]] && ! g "${TESTDIR}/removal-fd/plain"; then
    pass "a path the reading does not leave returns 8 with nothing written"
else
    fail "a plain path under the removal mode: '$(_san "${rb_out}")'"
fi

# ── A walk that could not write a path ───────────────────────────────────────────────────────────────────────────
# A copy of the installed helper with stub functions inserted after its PATH line, which the fixed PATH does not reach:
# chgrp, setfacl, chmod and getfacl log the call and fail on a path whose name carries a marker, stat removes a path
# named `vanish` ahead of the pin, find exits 1 after its listing where asked, and `command -v setfacl` does not find
# setfacl where asked. `bash -p` runs the copy as the helper runs, so each case drives the real walk over a fixture
# tree.
section "ai-tools-setfacl: a walk that could not write a path finishes, counts it once and exits 1"
cat > "${TESTDIR}/walk-stubs.sh" <<'STUBS'
# The target's last component, read through /proc/self/fd, so a marker names one path and not the paths under it.
_walk_stub_target() {
    local last target; for last; do :; done
    target="$(readlink -- "${last}" 2>/dev/null)" || target="${last}"
    printf '%s' "${target##*/}"
}
chgrp() {
    local t; t="$(_walk_stub_target "$@")"; printf 'chgrp %s\n' "${t}" >> "${WALK_STUB_LOG}"
    [[ "${t}" != *fail-chgrp* ]] || return 1
    command chgrp "$@"
}
setfacl() {
    local t; t="$(_walk_stub_target "$@")"; printf 'setfacl %s %s %s\n' "$1" "$2" "${t}" >> "${WALK_STUB_LOG}"
    [[ "${t}" != *fail-chgrp* && "${t}" != *fail-acl* ]] || return 1
    [[ "$1" != -d || "${t}" != *fail-default* ]] || return 1
    [[ "$2" != -x || "${t}" != *fail-strip* ]] || return 1
    command setfacl "$@"
}
chmod() {
    local t; t="$(_walk_stub_target "$@")"; printf 'chmod %s %s\n' "$2" "${t}" >> "${WALK_STUB_LOG}"
    [[ "${t}" != *fail-chgrp* && ( "$2" != o-rwx || "${t}" != *fail-chmod* ) ]] || return 1
    command chmod "$@"
}
getfacl() { local t; t="$(_walk_stub_target "$@")"; [[ "${t}" != *unread-root* ]] || return 1; command getfacl "$@"; }
# Under WALK_STUB_TRANSLATE=1 stat prints the type names as a translated locale does, unless it runs under LC_ALL=C.
stat() {
    local a; for a; do [[ "${a}" != */vanish ]] || rm -f -- "${a}"; done
    if [[ "${WALK_STUB_TRANSLATE:-0}" == 1 && "${LC_ALL:-}" != C ]]; then
        command stat "$@" | sed -e 's/regular empty file$/prázdný obyčejný soubor/' -e 's/regular file$/obyčejný soubor/' \
            -e 's/directory$/adresář/'
        return "${PIPESTATUS[0]}"
    fi
    command stat "$@"
}
find() {
    command find "$@"; local s=$?
    [[ "${WALK_STUB_FIND_FAILS:-0}" != 1 ]] || { printf "find: '/stub/unreadable': Permission denied\n" >&2; return 1; }
    return "${s}"
}
command() {
    if [[ "${WALK_STUB_NO_SETFACL:-0}" == 1 && "${1:-}" == -v && "${2:-}" == setfacl ]]; then return 1; fi
    builtin command "$@"
}
# A journald record the helper writes goes to WALK_STUB_JOURNAL, one entry's fields and then `--`.
logger() {
    if [[ -n "${WALK_STUB_JOURNAL:-}" && "${1:-}" == --journald ]]; then { cat; printf -- '--\n'; } >> "${WALK_STUB_JOURNAL}"; return 0; fi
    builtin command logger "$@"
}
STUBS
awk -v stubs="$(cat "${TESTDIR}/walk-stubs.sh")" '{ print } /^export PATH$/ && !done { print stubs; done = 1 }' \
    "${HELPER}" > "${TESTDIR}/setfacl-stubbed"
walk_log="${TESTDIR}/walk-stub.log"
# run_stubbed <log-name> <helper-args...>: the stubbed copy, its stderr in WALK_ERR, its status in WALK_RC.
run_stubbed() {
    local name="$1"; shift
    : > "${walk_log}"; WALK_RC=0
    : > "${TESTDIR}/${name}.journal"
    WALK_OUT="$(WALK_STUB_LOG="${walk_log}" WALK_STUB_JOURNAL="${TESTDIR}/${name}.journal" \
        setsid bash -p "${WALK_COPY:-${TESTDIR}/setfacl-stubbed}" "$@" < /dev/null \
        2> "${TESTDIR}/${name}.err")" || WALK_RC=$?
    WALK_ERR="$(cat "${TESTDIR}/${name}.err")"
}
# journal_result <name> <message-prefix>: the AI_TOOLS_RESULT of the record run_stubbed <name> wrote whose MESSAGE opens
# with <message-prefix>, or `none`.
journal_result() {
    awk -v prefix="MESSAGE=$2" '
        /^--$/ { if (hit) { print (result == "" ? "none" : result); found = 1; exit } hit = 0; result = ""; next }
        index($0, prefix) == 1 { hit = 1 }
        /^AI_TOOLS_RESULT=/ { result = substr($0, 17) }
        END { if (!found) print "none" }
    ' "${TESTDIR}/$1.journal"
}
if ! command grep -q '^_walk_stub_target' "${TESTDIR}/setfacl-stubbed"; then
    fail "the stubbed copy of ${HELPER} does not carry the stubs -- the cases below are not evidence"
fi
# The tree: two paths whose chgrp fails, a directory among them holding a file, a directory whose default ACL write
# fails after its access ACL took, an owner-only directory whose strip fails holding a file, a path removed at the pin,
# and a plain file.
wf="${TESTDIR}/walk-failures"
mkdir -p "${wf}/fail-chgrp-dir" "${wf}/fail-default" "${wf}/fail-strip-sealed"
for wf_file in fail-chgrp-file fail-chgrp-dir/inner fail-strip-sealed/inside plain vanish; do printf 'x\n' > "${wf}/${wf_file}"; done
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wf}"
chgrp "${SANDBOX_GROUP}" "${wf}" "${wf}/fail-default" "${wf}/fail-chgrp-dir/inner" "${wf}/plain" "${wf}/vanish" \
    "${wf}/fail-strip-sealed"
chmod 2750 "${wf}" "${wf}/fail-default"; chmod 0750 "${wf}/fail-chgrp-dir"
chmod 0640 "${wf}/fail-chgrp-file" "${wf}/fail-chgrp-dir/inner" "${wf}/fail-strip-sealed/inside" "${wf}/plain" "${wf}/vanish"
setfacl -m "d:g:${SANDBOX_GROUP}:rwx" "${wf}/fail-strip-sealed"; chmod 2700 "${wf}/fail-strip-sealed"
mk_allowlist "@ ${wf}"
run_stubbed walk-failures "${wf}"
assert_msg MSG-V7C5 "${WALK_ERR}" "the paths the walk could not write are counted under their own code"
if (( WALK_RC == 1 )) && command grep -q "ACL changes failed on 4 paths" <<< "${WALK_ERR}"; then
    pass "a walk with failed writes finishes and exits 1, each failed path counted once: 4 paths"
else
    fail "the walk with failed writes: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
if ! command grep -qE "^setfacl .* fail-chgrp-(file|dir)$|^chmod g\+s fail-chgrp-dir$" "${walk_log}" \
        && command grep -qx "chgrp fail-chgrp-dir" "${walk_log}"; then
    pass "after a failed chgrp the path takes no setgid bit, no mask, no entry and no default ACL"
else
    fail "a write followed the failed chgrp: $(_san "$(command grep fail-chgrp "${walk_log}")")"
fi
if g "${wf}/fail-chgrp-dir/inner" && g "${wf}/plain" && g "${wf}/fail-default"; then
    pass "the walk goes on: the file under the failed directory, the plain file and the access ACL that took are written"
else
    fail "the walk did not go on past the failed paths: $(getfacl -p "${wf}/fail-chgrp-dir/inner" "${wf}/plain" 2>/dev/null | tr '\n' ' ')"
fi
if ! g "${wf}/fail-strip-sealed/inside" && dg "${wf}/fail-strip-sealed"; then
    pass "an owner-only directory whose strip failed keeps the default entry, is counted, and keeps its subtree out of the walk"
else
    fail "the sealed directory whose strip failed: $(getfacl -p "${wf}/fail-strip-sealed" 2>/dev/null | tr '\n' ' '), inside $(getfacl -p "${wf}/fail-strip-sealed/inside" 2>/dev/null | tr '\n' ' ')"
fi
if [[ ! -e "${wf}/vanish" ]] && ! command grep -q vanish <<< "${WALK_ERR}"; then
    pass "a path removed between the listing and the pin is not counted among the failed paths"
else
    fail "the path removed at the pin: $(_san "${WALK_ERR}")"
fi
# A tree whose one path is removed at the pin: the walk completes, exit 0 and no count.
wv="${TESTDIR}/walk-vanish"
mkdir -p "${wv}"; printf 'x\n' > "${wv}/vanish"; printf 'y\n' > "${wv}/plain"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${wv}"; chmod 2750 "${wv}"; chmod 0640 "${wv}/vanish" "${wv}/plain"
mk_allowlist "@ ${wv}"
run_stubbed walk-vanish "${wv}"
if (( WALK_RC == 0 )) && ! command grep -qx MSG-V7C5 <<< "${WALK_ERR}" && g "${wv}/plain"; then
    pass "a walk whose only missing path vanished at the pin exits 0 without a count"
else
    fail "a walk over a path removed at the pin: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
# A listing that exits 1 after it printed the paths: the walk writes what it read and exits 1 under its code.
wl="${TESTDIR}/walk-listing"
mkdir -p "${wl}"; printf 'x\n' > "${wl}/plain"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${wl}"; chmod 2750 "${wl}"; chmod 0640 "${wl}/plain"
mk_allowlist "@ ${wl}"
WALK_STUB_FIND_FAILS=1 run_stubbed walk-listing "${wl}"
assert_msg MSG-A7R8 "${WALK_ERR}" "a listing that did not complete is reported under its own code"
if (( WALK_RC == 1 )) && g "${wl}/plain" && command grep -qF "find: '/stub/unreadable': Permission denied" <<< "${WALK_ERR}"; then
    pass "a listing that exits 1 after its paths: the paths it printed are written, find's error is shown, and the walk exits 1"
else
    fail "a listing that failed: rc=${WALK_RC}, plain $(getfacl -p "${wl}/plain" 2>/dev/null | tr '\n' ' ')"
fi
run_stubbed walk-listing-control "${wl}"
if (( WALK_RC == 0 )) && ! command grep -qx MSG-A7R8 <<< "${WALK_ERR}"; then
    pass "control: the same tree with the listing that completes exits 0"
else
    fail "control: the stubbed copy over a listing that completes: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
# No setfacl on the host: the grant walk and the removal mode each exit 1 under MSG-V3W8 with the tree as it was.
wn="${TESTDIR}/walk-no-setfacl"
mkdir -p "${wn}"; printf 'x\n' > "${wn}/plain"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${wn}"; chmod 0750 "${wn}"; chmod 0644 "${wn}/plain"
mk_allowlist "@ ${wn}"
for wn_mode in grant removal; do
    wn_args=("${wn}"); [[ "${wn_mode}" == grant ]] || wn_args=(--remove-other-bits "${wn}")
    WALK_STUB_NO_SETFACL=1 run_stubbed "walk-no-setfacl-${wn_mode}" "${wn_args[@]}"
    if (( WALK_RC == 1 )) && command grep -qx MSG-V3W8 <<< "${WALK_ERR}" && ! g "${wn}/plain" \
            && [[ "$(stat -c '%a %G' "${wn}/plain")" == "644 ${PROJECTS_GROUP}" ]]; then
        pass "without setfacl the ${wn_mode} mode exits 1 under MSG-V3W8 and leaves the tree as it was"
    else
        fail "without setfacl, ${wn_mode}: rc=${WALK_RC}, $(stat -c '%a %G' "${wn}/plain"), $(_san "${WALK_ERR}")"
    fi
done
# The removal mode over a root it leaves: 4 for another account's entry and 5 for an ACL that does not read, the root's
# own permissions for others removed, and 1 where the removal on a path it leaves fails.
rr="${TESTDIR}/removal-root" ru="${TESTDIR}/unread-root" rc_dir="${TESTDIR}/removal-chmod"
for rr_dir in "${rr}" "${ru}" "${rc_dir}"; do mkdir -p "${rr_dir}"; printf 'x\n' > "${rr_dir}/plain"; done
printf 'x\n' > "${rc_dir}/fail-chmod-left"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${rr}" "${ru}" "${rc_dir}"
chmod 0755 "${rr}" "${ru}"; chmod 0750 "${rc_dir}"; chmod 0644 "${rr}/plain" "${ru}/plain" "${rc_dir}/fail-chmod-left"
setfacl -n -m "u:65533:rwx,m::r-x" "${rr}"
setfacl -n -m "u:65533:rw-,m::r--" "${rc_dir}/fail-chmod-left"
mk_allowlist "@ ${rr}" "@ ${ru}" "@ ${rc_dir}"
run_stubbed removal-root --remove-other-bits "${rr}"
if (( WALK_RC == 4 )) && command grep -qx MSG-W9K4 <<< "${WALK_ERR}" && (( (8#$(stat -c '%a' "${rr}") & 07) == 0 )) \
        && [[ "$(journal_result removal-root "removed the permissions for others")" == failed ]]; then
    pass "the removal mode over a root left for an entry exits 4, the root's permissions for others removed, its record failed"
else
    fail "the removal over a left root: rc=${WALK_RC}, $(stat -c '%a' "${rr}"), record $(journal_result removal-root "removed the permissions for others"), $(_san "${WALK_ERR}")"
fi
run_stubbed grant-root "${rr}"
if (( WALK_RC == 4 )) && [[ "$(journal_result grant-root "ACL-normalized")" == failed ]]; then
    pass "the grant walk over the same root exits 4 and records the walk as failed"
else
    fail "the grant walk over a left root: rc=${WALK_RC}, record $(journal_result grant-root "ACL-normalized")"
fi
run_stubbed unread-root --remove-other-bits "${ru}"
if (( WALK_RC == 5 )) && command grep -qx MSG-E5K8 <<< "${WALK_ERR}" && (( (8#$(stat -c '%a' "${ru}") & 07) == 0 )) \
        && [[ "$(journal_result unread-root "removed the permissions for others")" == failed ]]; then
    pass "the removal mode over a root whose ACL does not read exits 5, the root's permissions for others removed, its record failed"
else
    fail "the removal over an unread root: rc=${WALK_RC}, $(stat -c '%a' "${ru}"), record $(journal_result unread-root "removed the permissions for others"), $(_san "${WALK_ERR}")"
fi
rk="${TESTDIR}/record-control"
mkdir -p "${rk}"; printf 'x\n' > "${rk}/plain"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${rk}"; chmod 2750 "${rk}"; chmod 0640 "${rk}/plain"
mk_allowlist "@ ${rk}" "@ ${rr}" "@ ${ru}" "@ ${rc_dir}"
run_stubbed record-control "${rk}"
if (( WALK_RC == 0 )) && [[ "$(journal_result record-control "ACL-normalized")" == ok ]]; then
    pass "control: a walk that completes records ok"
else
    fail "control: a completed walk: rc=${WALK_RC}, record $(journal_result record-control "ACL-normalized") -- the failed records above are not evidence"
fi
run_stubbed removal-chmod --remove-other-bits "${rc_dir}"
if (( WALK_RC == 1 )) && [[ "$(stat -c '%a' "${rc_dir}/fail-chmod-left")" == 644 ]] \
        && command grep -qx MSG-V7C5 <<< "${WALK_ERR}"; then
    pass "a removal whose chmod fails exits 1 from the helper, the path counted"
else
    fail "a removal whose chmod fails: rc=${WALK_RC}, $(stat -c '%a' "${rc_dir}/fail-chmod-left"), $(_san "${WALK_ERR}")"
fi

# A caller whose locale translates stat's type names: sudo passes LANG and LC_* through, and the helper reads the type
# in the C locale. A plain tree is granted and exits 0, and a root holding a default entry the default mask would widen
# is left at 4 in the removal mode. The same copy with the type read in the caller's locale is the control: it reads
# each directory as a pin that does not hold a directory or a file, and exits 1 in both modes.
sed 's/LC_ALL=C stat -L -c/stat -L -c/' "${TESTDIR}/setfacl-stubbed" > "${TESTDIR}/setfacl-stubbed-unpinned"
wt="${TESTDIR}/walk-translated" wd="${TESTDIR}/walk-translated-default"
mkdir -p "${wt}/sub" "${wd}"; printf 'x\n' > "${wt}/sub/plain"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${wt}" "${wd}"; chmod 2750 "${wt}" "${wt}/sub" "${wd}"
chmod 0640 "${wt}/sub/plain"
setfacl -n -m "d:u::rwx,d:g::r-x,d:o::---,d:u:65533:rwx,d:m::r-x" "${wd}"
mk_allowlist "@ ${wt}" "@ ${wd}"
if ! command grep -q 'LC_ALL=C stat -L -c' "${TESTDIR}/setfacl-stubbed" \
        || command grep -q 'LC_ALL=C stat -L -c' "${TESTDIR}/setfacl-stubbed-unpinned"; then
    fail "the copies for the translated locale do not differ in the type read -- the cases below are not evidence"
fi
WALK_STUB_TRANSLATE=1 run_stubbed walk-translated "${wt}"
if (( WALK_RC == 0 )) && g "${wt}/sub" && g "${wt}/sub/plain" && dg "${wt}/sub"; then
    pass "under a translated locale the walk grants a plain tree, a directory's default ACL included, and exits 0"
else
    fail "under a translated locale: rc=${WALK_RC}, $(getfacl -p "${wt}/sub" 2>/dev/null | tr '\n' ' '), $(_san "${WALK_ERR}")"
fi
WALK_STUB_TRANSLATE=1 run_stubbed walk-translated-default --remove-other-bits "${wd}"
if (( WALK_RC == 4 )) && command grep -qx MSG-W9K4 <<< "${WALK_ERR}"; then
    pass "under a translated locale the removal mode leaves a root whose default entry would gain, exit 4"
else
    fail "the removal over a default-only conflict under a translated locale: rc=${WALK_RC}, $(_san "${WALK_ERR}")"
fi
setfacl -b "${wt}" "${wt}/sub" "${wt}/sub/plain"
WALK_COPY="${TESTDIR}/setfacl-stubbed-unpinned" WALK_STUB_TRANSLATE=1 run_stubbed walk-translated-control "${wt}"
wt_control="${WALK_RC}"
WALK_COPY="${TESTDIR}/setfacl-stubbed-unpinned" WALK_STUB_TRANSLATE=1 \
    run_stubbed walk-translated-default-control --remove-other-bits "${wd}"
if (( wt_control == 1 && WALK_RC == 1 )); then
    pass "control: with the type read in the caller's locale both walks read the directories as failed pins, exit 1"
else
    fail "control: the unpinned copy gave ${wt_control} and ${WALK_RC} -- the translated cases above are not evidence"
fi

section "ai-tools-setfacl: a root overlapping an operator's ai-tools configuration is refused"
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

# ── An entry listed after a name that ends in an incomplete character ─────────────────────────────────────────────
# The state tests/unit/setgid.sh drives for the group walk (shellcheck.rule.md, ref-section-c3u9): each directory
# the walk leaves with its subtree is the only entry of a parent whose name ends in the byte 0xc3, so find lists it
# right after that name. The file and the directory inside it do not take the grant, in the main walk
# and in the `--with-git` pass, while a plain file beside the parent does. A third project, whose own name ends
# in the byte, holds `.git` alone with SKIP_VCS_DIRS cleared, where the walk's own guard is what leaves `.git`
# to `--with-git`. The same trees under the C locale are the control.
section "ai-tools-setfacl: an entry listed after a name ending in an incomplete character"
listing_byte="$(printf '\303')"
# make_inner_pair <dir>: a file and a directory in <dir>, for a grant to show on.
make_inner_pair() { mkdir -p "$1/inner-dir"; : > "$1/inner-file"; }
# own_fixture <tree>: the projects user's, in that user's group, directories 0750 and files 0640.
own_fixture() {
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"
    find "$1" -type d -exec chmod g-s {} + -exec chmod 0750 {} +
    find "$1" -type f -exec chmod 0640 {} +
}
# carries_grant <path>: <path> holds a sandbox-group entry, access or default, or is in the sandbox group.
carries_grant() { g "$1" || dg "$1" || [[ "$(stat -c '%G' "$1")" == "${SANDBOX_GROUP}" ]]; }
# describe_grants <path...>: each path's group, mode and entries, on one line.
describe_grants() {
    local path
    for path; do
        printf '%s [%s] ' "$(stat -c '%G %a' "${path}")" "$(getfacl -p -c -n "${path}" 2>/dev/null | tr '\n' ' ')"
    done
}
# report_ungranted <name> <path...>: the row passes where no path carries the grant.
report_ungranted() {
    local name="$1" path status=0; shift
    for path; do ! carries_grant "${path}" || status=1; done
    report_row "${name}" "${status}" "$(describe_grants "$@")"
}
# drive_listing_rows <label> <locale>: three projects of its own, their rows named under <label>, each run
# under <locale>.
drive_listing_rows() {
    local label="$1" locale="$2" kind dir rc status
    local tree="${TESTDIR}/listing-$2" git_tree="${TESTDIR}/listing-git-$2"
    local vcs_tree="${TESTDIR}/listing-vcs-$2-${listing_byte}"
    local -a kinds=( secret-named owner-only left )
    local -A dir_of=( [secret-named]="${tree}/secret-${listing_byte}/.env" [owner-only]="${tree}/sealed-${listing_byte}/closed"
                      [left]="${tree}/left-${listing_byte}/shared" )
    local git_secret="${git_tree}/.git/kept-${listing_byte}/.env"
    for dir in "${dir_of[@]}" "${git_secret}" "${vcs_tree}/.git"; do make_inner_pair "${dir}"; done
    : > "${tree}/plain"; : > "${git_tree}/.git/plain"
    own_fixture "${tree}"; own_fixture "${git_tree}"; own_fixture "${vcs_tree}"
    chmod 0700 "${dir_of[owner-only]}"
    setfacl -n -m "user:65533:rwx,mask::r-x" "${dir_of[left]}"
    status=0
    [[ "$(stat -c '%a' "${dir_of[owner-only]}")" == 700 ]] || status=1
    command grep -qE '^user:65533:rwx[[:space:]]+#effective:r-x' <<<"$(getfacl -p -n -- "${dir_of[left]}" 2>/dev/null)" || status=1
    for dir in "${dir_of[@]}" "${git_secret}" "${vcs_tree}/.git"; do
        if carries_grant "${dir}/inner-file" || carries_grant "${dir}/inner-dir"; then status=1; fi
    done
    report_row "${label}: fixture: no inner path carries the grant, under the directories the walks leave" "${status}" \
        "$(describe_grants "${dir_of[owner-only]}" "${dir_of[left]}")"

    mk_allowlist "@ ${tree}"
    rc=0; LC_ALL="${locale}" setsid "${HELPER}" "${tree}" < /dev/null > /dev/null 2>&1 || rc=$?
    for kind in "${kinds[@]}"; do
        report_ungranted "${label}: the file and the directory inside the ${kind} directory do not take the grant" \
            "${dir_of[${kind}]}/inner-file" "${dir_of[${kind}]}/inner-dir"
    done
    status=0; (( rc == 0 )) && g "${tree}/plain" && u "${tree}/plain" || status=1
    report_row "${label}: the file beside the parents takes the grant and the walk exits 0" "${status}" \
        "exit ${rc}, $(describe_grants "${tree}/plain")"

    mk_allowlist "@ ${git_tree}"
    rc=0; LC_ALL="${locale}" setsid "${HELPER}" --with-git "${git_tree}" < /dev/null > /dev/null 2>&1 || rc=$?
    report_ungranted "${label}: --with-git: the file and the directory inside the secret-named directory under .git do not take the grant" \
        "${git_secret}/inner-file" "${git_secret}/inner-dir"
    status=0; (( rc == 0 )) && g "${git_tree}/.git/plain" && u "${git_tree}/.git/plain" || status=1
    report_row "${label}: --with-git: the file under .git beside the parent takes the grant and the run exits 0" "${status}" \
        "exit ${rc}, $(describe_grants "${git_tree}/.git/plain")"

    # mk_allowlist rewrites operator.conf, so the cleared list goes in after it.
    mk_allowlist "@ ${vcs_tree}"
    printf 'SKIP_VCS_DIRS=[]\n' >> "${TESTDIR}/operator.conf"
    rc=0; LC_ALL="${locale}" setsid "${HELPER}" "${vcs_tree}" < /dev/null > /dev/null 2>&1 || rc=$?
    report_ungranted "${label}: with SKIP_VCS_DIRS cleared, .git as the only entry of the project keeps its contents without the grant" \
        "${vcs_tree}/.git/inner-file" "${vcs_tree}/.git/inner-dir"
    status=0; (( rc == 0 )) && g "${vcs_tree}" || status=1
    report_row "${label}: with SKIP_VCS_DIRS cleared, the project directory takes the grant and the walk exits 0" "${status}" \
        "exit ${rc}, $(describe_grants "${vcs_tree}")"
}
if select_utf8_locale utf8_locale "ai-tools-setfacl's listing rows"; then
    drive_listing_rows "listed under a UTF-8 locale" "${utf8_locale}"
    drive_listing_rows "control, listed under C" C
fi

finish
