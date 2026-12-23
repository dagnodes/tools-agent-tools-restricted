#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/path-order.sh
# Hermetic unit test for path-order.lib.sh: where an operator's shell finds an agent launcher, the reading
# `ai-tools-admin operators add` asks with, ai-tools.status re-checks with, and `ai-tools-admin system bootstrap`
# reports from.
#
# What makes it worth pinning is the direction each answer sends an operator. A launcher resolving to a file other than
# the wrapper means typing its name starts an UNCONFINED agent, so a verdict that read that state as fine would turn
# the one question standing between an operator and an unsandboxed session into a formality -- while a verdict
# that cried shadow on an unreadable probe would teach them to ignore it. So the truth table is driven whole, in both
# directions, and the two inputs that reach a shell or a terminal -- the launcher name interpolated into a command run
# as another account, and the path that command prints back -- are driven through the shapes they must refuse.
#
# Pure: the decision takes its inputs as arguments and the probing is separate (the split confinement.lib.sh makes),
# so this file drives the table with no account to probe and without root. The two impure readers are driven with their
# own dependencies stubbed as shell functions, which is also how the publishing contract is asserted from a real caller
# under `set -u`.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB="/usr/local/lib/ai-tools/path-order.lib.sh"
[[ -r "${LIB}" ]] || LIB="${REPO_ROOT}/src/usr/local/lib/ai-tools/path-order.lib.sh"

section "path-order.lib.sh: where an operator's shell finds an agent launcher (unit)"

if [[ ! -r "${LIB}" ]]; then
    skip "path-order" "library not found at ${LIB}"; finish; exit
fi
# shellcheck source=../../src/usr/local/lib/ai-tools/path-order.lib.sh
source "${LIB}"

WRAPPER="${AI_TOOLS_PATH_ORDER__WRAPPER_DIR}"

# verdict <expected-token> <expected-status> <what> <wired> <winner>...
verdict() {
    local want="$1" want_rc="$2" what="$3"; shift 3
    local got rc=0
    got="$(ai_tools_path_order__evaluate "$@")" || rc=$?
    if [[ "${got}" == "${want}" && "${rc}" -eq "${want_rc}" ]]; then
        pass "${what}"
    else
        fail "${what} (got ${got}/${rc}, expected ${want}/${want_rc})"
    fi
}

# ── (A) The verdict, in both directions ─────────────────────────────────────────────────────── `shadowed` is
# the answer an operator must never miss and `clear`/`wired` the ones that must not cry wolf, so each is driven
# with the winner that produces it.
verdict clear 0 "a launcher reaching the wrapper with no line wired reads as clear" \
    no "claude=${WRAPPER}/claude"
verdict wired 0 "the same reading with the line wired reads as wired" \
    yes "claude=${WRAPPER}/claude"
verdict shadowed 1 "a launcher resolving elsewhere is shadowed" \
    no "claude=/home/op/.nvm/versions/node/v22.0.0/bin/claude"
# The one case a grep of the init files would get wrong, and the reason the reading is taken from a shell: the line is
# present AND something after it prepends to PATH. Appending the line again would edit the file and leave the ordering
# as it was, so this must not read as wired.
verdict shadowed 1 "a wired account whose launcher still resolves elsewhere is shadowed, not wired" \
    yes "claude=/home/op/.nvm/versions/node/v22.0.0/bin/claude"
# A directory whose name merely begins with the wrapper's holds a different binary, so it does not pass.
verdict shadowed 1 "a sibling directory sharing the wrapper's name prefix does not pass" \
    no "claude=${WRAPPER}-local/claude"
# The wrapper path is matched per launcher, so the right binary under the right directory is what passes -- not any path
# under it.
verdict shadowed 1 "the wrapper directory with another binary's name does not pass" \
    no "claude=${WRAPPER}/claude-old"
verdict unknown 2 "an unreadable reading is unknown, never a shadow and never a clean bill" \
    no "claude=?"
verdict clear 0 "a launcher with no wrapper installed is not a fault" \
    no "claude="
verdict unknown 2 "no launcher to name reads as unknown rather than as a clean bill" no
# Precedence: one shadowed launcher is a fact about the account whatever another probe did.
verdict shadowed 1 "a shadow outranks an unreadable sibling reading" \
    yes "claude=?" "codex=/opt/elsewhere/codex"
verdict unknown 2 "with no shadow, one unreadable reading carries the verdict" \
    yes "claude=${WRAPPER}/claude" "codex=?"

# ── (B) The two inputs that reach a shell or a terminal ───────────────────────────────────────
# The launcher name is interpolated into a command run as another account, so anything outside a launcher's own charset
# must not be probed at all.
accepted=""
for bad in 'cl;id' 'cl$(id)' 'cl aude' 'cl`id`' 'cl|id' '../claude' '' 'cl&id' 'cl>x'; do
    ai_tools_path_order__is_launcher_valid "${bad}" && { accepted="${bad}"; break; }
done
if [[ -z "${accepted}" ]]; then
    pass "a launcher name carrying shell syntax is refused before it reaches a command"
else
    fail "accepted a launcher name carrying shell syntax: ${accepted}"
fi
if ai_tools_path_order__is_launcher_valid claude && ai_tools_path_order__is_launcher_valid node-22 \
        && ai_tools_path_order__is_launcher_valid gemini.cli; then
    pass "an ordinary launcher name is accepted"
else
    fail "refused a launcher name in the shape a launcher has"
fi

# The probe's answer is rendered to a terminal and compared against the wrapper path, so a relative path, an empty
# answer, and one carrying whitespace or an escape sequence are each refused.
if ai_tools_path_order__is_readable "${WRAPPER}/claude" \
        && ! ai_tools_path_order__is_readable "bin/claude" \
        && ! ai_tools_path_order__is_readable "" \
        && ! ai_tools_path_order__is_readable "/usr/local/bin/cl aude" \
        && ! ai_tools_path_order__is_readable "$(printf '/usr/local/bin/\033[2Kclaude')"; then
    pass "only an absolute path with no whitespace or control byte is read as an answer"
else
    fail "accepted a probe answer that is not a path this report can compare or print"
fi

# ── (C) The wiring flag, over real files ─────────────────────────────────────────────────────
mktestdir
printf '# nothing here\n' > "${TESTDIR}/bashrc.plain"
printf 'export NVM_DIR="$HOME/.nvm"\n%s\n' "${AI_TOOLS_PATH_ORDER__GUARD}" > "${TESTDIR}/bashrc.wired"
# An operator who wrote the line themselves, in their own spelling: matched on the fragment path, so their file counts
# as wired and the enrolment does not append a second copy.
printf 'source %s\n' "${AI_TOOLS_PATH_ORDER__FRAGMENT}" > "${TESTDIR}/bashrc.byhand"

if [[ "$(ai_tools_path_order__read_guard_state "${TESTDIR}/bashrc.plain")" == no \
   && "$(ai_tools_path_order__read_guard_state "${TESTDIR}/bashrc.wired")" == yes \
   && "$(ai_tools_path_order__read_guard_state "${TESTDIR}/bashrc.byhand")" == yes \
   && "$(ai_tools_path_order__read_guard_state "${TESTDIR}/absent" "${TESTDIR}/bashrc.wired")" == yes \
   && "$(ai_tools_path_order__read_guard_state "${TESTDIR}/absent")" == no ]]; then
    pass "the fragment is found however the line is spelled, and a missing file is not an error"
else
    fail "the wiring flag misread one of its files"
fi

# ── (C2) The repoint an upgrade owes a host wired to the former fragment name ──────────────────
# The guard line succeeds when the file is absent, so a rename that left it naming the old path would stop the ordering
# applying with no message on screen -- the silent state the rest of this library exists to catch. The bound on the edit
# is asserted with it: one path token inside a line this project wrote, and the rest of the file byte-identical.
printf 'export NVM_DIR="$HOME/.nvm"\n%s\n# a line of the operator own\n' \
    "[[ -f ${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER} ]] && source ${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER} || true" \
    > "${TESTDIR}/.bashrc.former"
chmod 600 "${TESTDIR}/.bashrc.former"
printf '# an account that never had the line\n' > "${TESTDIR}/.bashrc.none"
cp -p "${TESTDIR}/.bashrc.none" "${TESTDIR}/none.before"

repointed="$(ai_tools_path_order__repoint "${TESTDIR}/.bashrc.former" "${TESTDIR}/.bashrc.none" \
    "${TESTDIR}/absent")"
if [[ "${repointed}" == $'repointed\t'"${TESTDIR}/.bashrc.former" ]]; then
    pass "only the file naming the former fragment is rewritten, and a missing file is no error"
else
    fail "the repoint reported the wrong set of files (${repointed})"
fi
if [[ "$(ai_tools_path_order__read_guard_state "${TESTDIR}/.bashrc.former")" == yes ]] \
        && ! grep -qF "${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER}" "${TESTDIR}/.bashrc.former" \
        && grep -qF 'export NVM_DIR' "${TESTDIR}/.bashrc.former" \
        && grep -qF '# a line of the operator own' "${TESTDIR}/.bashrc.former"; then
    pass "the guard line now names the current fragment and the rest of the file is untouched"
else
    fail "the repoint did not rewrite the guard line, or rewrote more than it"
fi
if cmp -s "${TESTDIR}/.bashrc.none" "${TESTDIR}/none.before"; then
    pass "an account that never had the line does not acquire one"
else
    fail "wrote a guard line into a file that named neither fragment"
fi
# The file is rewritten through its own inode, because this runs as root against an account's dotfile: a fresh file
# would land root-owned and readable by nobody who needs it.
if [[ "$(perm "${TESTDIR}/.bashrc.former")" == 600 ]]; then
    pass "the file keeps the mode its account gave it"
else
    fail "the repoint changed the file's mode ($(perm "${TESTDIR}/.bashrc.former"))"
fi
# No sidecar: the rename does not change what the line does, so the repointed line behaves as the old one did
# and a backup would only preserve a path resolving to a file that is gone.
shopt -s nullglob
sidecars=( "${TESTDIR}/.bashrc.former".* )
shopt -u nullglob
if [[ ${#sidecars[@]} -eq 0 ]]; then
    pass "the repoint leaves no sidecar beside the file it rewrote"
else
    fail "the repoint wrote ${#sidecars[@]} sidecar(s): ${sidecars[*]}"
fi
if [[ -z "$(ai_tools_path_order__repoint "${TESTDIR}/.bashrc.former")" ]]; then
    pass "a second pass rewrites nothing -- the repoint is idempotent"
else
    fail "the repoint rewrote a file that already names the current fragment"
fi

# The bound is one line: the guard line as `operators add` wrote it, matched whole. Each fixture's expected bytes are
# written beside it, so a trailing blank line, a missing final newline and a mention elsewhere are compared as bytes.
former_guard="[[ -f ${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER} ]] && source ${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER} || true"
former_path="${AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER}"
# expect_repoint <what> <content> <expected content>: repoint a file holding <content>, and compare the bytes,
# the inode, the owner and the mode afterwards.
expect_repoint() {
    local what="$1" file="${TESTDIR}/bytes" before after row
    printf '%s' "$2" > "${file}"; chmod 640 "${file}"; printf '%s' "$3" > "${TESTDIR}/bytes.expected"
    before="$(stat -c '%i %u:%g %a' "${file}")"
    row="$(ai_tools_path_order__repoint "${file}")"
    after="$(stat -c '%i %u:%g %a' "${file}")"
    if cmp -s "${file}" "${TESTDIR}/bytes.expected" && [[ "${after}" == "${before}" ]] \
            && [[ "$2" == "$3" && -z "${row}" || "$2" != "$3" && "${row}" == $'repointed\t'"${file}" ]]; then
        pass "${what}"
    else
        fail "${what}: identity ${before} -> ${after}, row '${row}', content $(od -An -c "${file}" | tr -s '\n ' ' ')"
    fi
}
expect_repoint "trailing blank lines are kept" \
    $'a\n'"${former_guard}"$'\n\n\n' $'a\n'"${AI_TOOLS_PATH_ORDER__GUARD}"$'\n\n\n'
expect_repoint "a missing final newline stays missing, on the guard line itself" \
    $'\n\na\n'"${former_guard}" $'\n\na\n'"${AI_TOOLS_PATH_ORDER__GUARD}"
expect_repoint "each of two guard lines in a row is repointed" \
    "${former_guard}"$'\n'"${former_guard}"$'\n' "${AI_TOOLS_PATH_ORDER__GUARD}"$'\n'"${AI_TOOLS_PATH_ORDER__GUARD}"$'\n'
expect_repoint "a mention of the former path outside the guard line is left as written, beside one that is repointed" \
    "# was ${former_path}"$'\n'"${former_guard}"$'\n'"echo ${former_path} # ${former_guard}"$'\n' \
    "# was ${former_path}"$'\n'"${AI_TOOLS_PATH_ORDER__GUARD}"$'\n'"echo ${former_path} # ${former_guard}"$'\n'
expect_repoint "a file that only mentions the former path is left byte for byte" \
    "source ${former_path}"$'\n' "source ${former_path}"$'\n'
expect_repoint "a byte outside UTF-8 is kept" \
    $'x=\xff\xe9\n'"${former_guard}"$'\n' $'x=\xff\xe9\n'"${AI_TOOLS_PATH_ORDER__GUARD}"$'\n'
printf 'a\0b\n%s\n' "${former_guard}" > "${TESTDIR}/nul"; cp "${TESTDIR}/nul" "${TESTDIR}/nul.before"
if [[ -z "$(ai_tools_path_order__repoint "${TESTDIR}/nul" 2>&1)" ]] && cmp -s "${TESTDIR}/nul" "${TESTDIR}/nul.before"; then
    pass "a file holding a NUL byte, which a shell variable drops, is not rewritten"
else
    fail "a file holding a NUL byte was rewritten"
fi

# The write in place rests on the two names being of one length.
if [[ "${#AI_TOOLS_PATH_ORDER__FRAGMENT}" == "${#AI_TOOLS_PATH_ORDER__FRAGMENT_FORMER}" ]]; then
    pass "the former and the current fragment names are of one length, which the write in place needs"
else
    fail "the former fragment name is of another length than the current one, so the repoint does not rewrite a file"
fi

# A write that fails leaves every byte of the file: the guard line is written over itself and the file is not truncated
# first. A soft file-size limit refuses a write past the first block, where this file's guard line sits; the same file
# without the limit is the control.
{ head -c 4000 /dev/zero | tr '\0' '#'; printf '\n%s\na last line\n' "${former_guard}"; } > "${TESTDIR}/long"
cp "${TESTDIR}/long" "${TESTDIR}/long.control"; cp "${TESTDIR}/long" "${TESTDIR}/long.before"
row="$( trap '' XFSZ; ulimit -S -f 1 && ai_tools_path_order__repoint "${TESTDIR}/long" )" || true
control_row="$(ai_tools_path_order__repoint "${TESTDIR}/long.control")"
if [[ "${row}" == $'failed\t'"${TESTDIR}/long" && "${control_row}" == $'repointed\t'"${TESTDIR}/long.control" ]] \
        && cmp -s "${TESTDIR}/long" "${TESTDIR}/long.before"; then
    pass "a write that fails is a failed row naming the file, which keeps every byte, and the control is repointed"
else
    fail "a failed write: row '${row}', control '${control_row}', $(stat -c %s "${TESTDIR}/long") bytes"
fi

# ── (C3) The accounts a repoint leaves without the ordering ────────────────────────────────────
# Every state named is one a person can end, and the others print no row. The account is this run's own, since a link's
# target is read as it, and getent answers the fixture home the case names.
stub_home=""
getent() { [[ "$2" != no-such-account ]] || return 2; printf '%s:x:1000:1000::%s:/bin/bash\n' "$2" "${stub_home}"; }
# expect_stale <what> <home fixture> [<state> <file under it>]: the one row for the home, or none.
expect_stale() {
    local what="$1" expected="" got
    stub_home="${TESTDIR}/homes/$2"
    (( $# < 4 )) || expected="${PROJECTS_USER}"$'\t'"$3"$'\t'"${stub_home}${4:+/$4}"
    got="$(ai_tools_path_order__find_stale_operators "${PROJECTS_USER}")"
    if [[ "${got}" == "${expected}" ]]; then pass "${what}"; else fail "${what}: '${got}', expected '${expected}'"; fi
}
for home in missing former mention both link link-current link-dangling directory; do mkdir -p "${TESTDIR}/homes/${home}/dots"; done
printf '%s\n' "${former_guard}" > "${TESTDIR}/homes/former/.bash_profile"
printf 'source %s\n' "${former_path}" > "${TESTDIR}/homes/mention/.bashrc"
printf '%s\n' "${former_guard}" "${AI_TOOLS_PATH_ORDER__GUARD}" > "${TESTDIR}/homes/both/.bashrc"
printf '%s\n' "# moved to ${AI_TOOLS_PATH_ORDER__FRAGMENT}" "${former_guard}" > "${TESTDIR}/homes/link/dots/bashrc"
printf '%s\n' "${AI_TOOLS_PATH_ORDER__GUARD}" > "${TESTDIR}/homes/link-current/dots/bashrc"
for home in link link-current link-dangling; do ln -s dots/bashrc "${TESTDIR}/homes/${home}/.bashrc"; done
mkdir "${TESTDIR}/homes/directory/.bashrc"
chmod -R a+rX "${TESTDIR}/homes"
expect_stale "a home with no init file is not named" missing
expect_stale "a guard line still naming the former fragment is named, whichever of the two files holds it" former former .bash_profile
expect_stale "a mention outside the guard line does not name the account" mention
expect_stale "a file that also holds the current guard line is not named: the ordering applies" both
expect_stale "a link whose target still holds the former guard line is named, a comment naming the current path beside it" link former-link .bashrc
expect_stale "a link whose target is current is not named: a link is no finding by itself" link-current
expect_stale "a link whose target cannot be read is named as that" link-dangling unreadable-link .bashrc
expect_stale "an init file that cannot be read is named" directory unreadable .bashrc
expect_stale "a home that cannot be read is named" no-such-home unreadable ""
if [[ -z "$(ai_tools_path_order__find_stale_operators no-such-account)" ]]; then
    pass "an account the database does not hold is not named"
else
    fail "named an account the database does not hold"
fi
before="$(cat "${TESTDIR}/homes/link/dots/bashrc")"
if [[ -z "$(ai_tools_path_order__repoint "${TESTDIR}/homes/link/.bashrc")" && -L "${TESTDIR}/homes/link/.bashrc" \
        && "$(cat "${TESTDIR}/homes/link/dots/bashrc")" == "${before}" ]]; then
    pass "the repoint does not write through a link"
else
    fail "the repoint wrote through a link"
fi
if (( EUID == 0 )); then
    chown root:root "${TESTDIR}/homes/link/dots/bashrc"; chmod 0600 "${TESTDIR}/homes/link/dots/bashrc"
    expect_stale "as root, a link's target is read as the account: one only root can read is not read" link unreadable-link .bashrc
else
    note "a link's target read as its account" "this run is not root, so the read is the account's own either way"
fi
unset -f getent

# ── (D) The reading this shell can take of itself ──────────────────────────────────────────── ai-tools.status
# resolves the launcher on its own PATH, which is the operator's. Only the answers that do not depend on this host's
# PATH are asserted: a name outside the charset, and a launcher whose wrapper is not installed -- both of which must
# resolve to no probe at all.
if [[ "$(ai_tools_path_order__read_winner_here 'cl;id')" == '?' ]]; then
    pass "a launcher name that cannot be probed reads as unreadable, not as resolved"
else
    fail "probed a launcher name that must never reach a command"
fi
missing="ai-tools-no-such-launcher"
if [[ -e "${WRAPPER}/${missing}" ]]; then
    skip "no-wrapper reading" "${WRAPPER}/${missing} exists on this host"
elif [[ -z "$(ai_tools_path_order__read_winner_here "${missing}")" ]]; then
    pass "a launcher with no wrapper installed reads as nothing to order"
else
    fail "reported an ordering for a launcher this host ships no wrapper for"
fi

# ── (D2) The wrapper is judged by the file it executes ─────────────────────────────────────── Where
# /usr/local/sbin is a symlink to /usr/local/bin and ranks first, `command -v` names the wrapper under the sbin
# spelling. Reading that as a string reports the sandbox wrapper as an unconfined agent, and reading every look-alike
# as the wrapper would hide a real one -- so the fixture holds the merged alias, a symlink and a hardlink (which execute
# the wrapper) and a copy and another binary (which do not), and a path that does not exist.
mkdir "${TESTDIR}/id" "${TESTDIR}/id/bin" "${TESTDIR}/id/realsbin" "${TESTDIR}/id/home"
printf '#!/bin/sh\n' > "${TESTDIR}/id/bin/claude"
printf '#!/bin/sh\n# another agent\n' > "${TESTDIR}/id/bin/other"
ln -s bin "${TESTDIR}/id/sbin"
ln -s ../bin/claude "${TESTDIR}/id/home/claude-link"
ln -s ../bin/other "${TESTDIR}/id/home/other-link"
cp "${TESTDIR}/id/bin/claude" "${TESTDIR}/id/realsbin/claude"
id_wrapper="${TESTDIR}/id/bin/claude"
hardlinked=0
ln "${id_wrapper}" "${TESTDIR}/id/home/claude-hard" 2>/dev/null && hardlinked=1
if [[ -L "${TESTDIR}/id/sbin" && -f "${TESTDIR}/id/sbin/claude" && -f "${TESTDIR}/id/realsbin/claude" \
      && -L "${TESTDIR}/id/home/claude-link" ]]; then
    pass "identity fixture: bin/claude, sbin -> bin, a copy in a real sbin, symlinks to the wrapper and to another file"
else
    fail "identity fixture was not created -- the rows below are not evidence"
fi

# as_wrapper_reads <expected: wrapper|own> <what> <winner>
as_wrapper_reads() {
    local want="$1" what="$2" winner="$3" got expected
    got="$(ai_tools_path_order__resolve_wrapper "${winner}" "${id_wrapper}")"
    if [[ "${want}" == wrapper ]]; then expected="${id_wrapper}"; else expected="${winner}"; fi
    if [[ "${got}" == "${expected}" ]]; then pass "${what}"; else fail "${what} (got ${got})"; fi
}
as_wrapper_reads wrapper "control: the wrapper's own path reads as the wrapper" "${id_wrapper}"
as_wrapper_reads wrapper "the wrapper reached through a merged sbin -> bin reads as the wrapper" \
    "${TESTDIR}/id/sbin/claude"
as_wrapper_reads wrapper "a symlink to the wrapper reads as the wrapper -- it executes the wrapper" \
    "${TESTDIR}/id/home/claude-link"
if (( hardlinked )); then
    as_wrapper_reads wrapper "a hardlink to the wrapper reads as the wrapper" "${TESTDIR}/id/home/claude-hard"
else
    skip "hardlink reading" "this filesystem refused a hardlink"
fi
as_wrapper_reads own "a copy of the wrapper in a real sbin keeps its own path, and so reads as shadowed" \
    "${TESTDIR}/id/realsbin/claude"
as_wrapper_reads own "a symlink to another binary keeps its own path" "${TESTDIR}/id/home/other-link"
as_wrapper_reads own "a path that does not exist keeps its own path, never the wrapper's" \
    "${TESTDIR}/id/nowhere/claude"

# The live probe, through a PATH alias of the real wrapper directory: the same shape the merged layout gives
# `command -v`, on any host that installs the CLI. /usr/local/bin is on an exec mount, so `command -v` resolves
# through the alias even where the fixture lives on a noexec /tmp.
probe_name="ai-tools"
ln -s "${WRAPPER}" "${TESTDIR}/id/alias"
if [[ ! -x "${WRAPPER}/${probe_name}" ]]; then
    skip "merged-alias probe" "${WRAPPER}/${probe_name} is not installed on this host"
else
    raw="$(PATH="${TESTDIR}/id/alias:/usr/bin:/bin" command -v -- "${probe_name}")"
    got="$(PATH="${TESTDIR}/id/alias:/usr/bin:/bin" ai_tools_path_order__read_winner_here "${probe_name}")"
    if [[ "${raw}" != "${TESTDIR}/id/alias/${probe_name}" ]]; then
        fail "merged-alias setup: command -v answered ${raw}, not the alias spelling"
    elif [[ "${got}" == "${WRAPPER}/${probe_name}" ]]; then
        pass "command -v answers the alias spelling and the probe reads it as ${WRAPPER}/${probe_name}"
    else
        fail "the probe read the wrapper reached through an alias as ${got}"
    fi
fi

# ── (E) What a caller is handed ──────────────────────────────────────────────────────────────
# The read publishes four names in its caller's shell rather than printing them, so the assertion is made from a real
# caller under `set -u`: a name it fails to publish aborts this file the same way it would abort an enrolment. The two
# dependencies are stubbed, so no account is probed.
ai_tools_path_order__list_launchers() { printf 'claude\ncodex\n'; }
ai_tools_path_order__read_winner_here() {
    case "$1" in
        claude) printf '%s\n' "/home/op/.nvm/versions/node/v22.0.0/bin/claude" ;;
        *)      printf '%s/%s\n' "${WRAPPER}" "$1" ;;
    esac
}
HOME="${TESTDIR}" ai_tools_path_order__read_here || true
if [[ "${AI_TOOLS_PATH_ORDER__STATE}" == shadowed \
   && "${AI_TOOLS_PATH_ORDER__SHADOW}" == "/home/op/.nvm/versions/node/v22.0.0/bin/claude" \
   && "${AI_TOOLS_PATH_ORDER__WIRED}" == no \
   && "${#AI_TOOLS_PATH_ORDER__WINNERS[@]}" -eq 2 ]]; then
    pass "the read publishes the verdict, the shadowing binary, the wiring flag and every winner"
else
    fail "the read did not publish what its callers report from"
fi

# The shadowing binary is what a message names, so the pair it came from decides which launcher the message is about --
# not whichever launcher happened to be read first.
ai_tools_path_order__read_user() {
    AI_TOOLS_PATH_ORDER__STATE=shadowed
    AI_TOOLS_PATH_ORDER__SHADOW="/home/$1/.nvm/versions/node/v22.0.0/bin/codex"
    AI_TOOLS_PATH_ORDER__WINNERS=( "claude=${WRAPPER}/claude" "codex=${AI_TOOLS_PATH_ORDER__SHADOW}" )
    return 1
}
out="$(ai_tools_path_order__find_shadowed_operators op)"
if [[ "${out}" == "op"$'\t'"codex"$'\t'"/home/op/.nvm/versions/node/v22.0.0/bin/codex" ]]; then
    pass "a shadowed account is reported as user, launcher and the binary that wins"
else
    fail "the per-operator report named the wrong launcher or the wrong binary (${out})"
fi

# Every other state is silence: a report that named an account it could not read would nag a host whose ordering is
# fine.
for state in wired clear unknown; do
    eval "ai_tools_path_order__read_user() {
        AI_TOOLS_PATH_ORDER__STATE=${state}
        AI_TOOLS_PATH_ORDER__SHADOW=''
        AI_TOOLS_PATH_ORDER__WINNERS=( \"claude=\${AI_TOOLS_PATH_ORDER__WRAPPER_DIR}/claude\" )
        return 0
    }"
    if [[ -n "$(ai_tools_path_order__find_shadowed_operators op)" ]]; then
        fail "named an operator whose ordering read as ${state}"
        break
    fi
done
if [[ -z "$(ai_tools_path_order__find_shadowed_operators op)" ]]; then
    pass "an account that is not shadowed is not named, whatever its state"
fi
if [[ -z "$(ai_tools_path_order__find_shadowed_operators)" ]]; then
    pass "a host with no operators reports nothing"
fi

# ── (Z) The session PATH and the fragment's Tier 1 are one order ─────────────────────────────── ai-tools-run pins
# a session's PATH as a unit property, and path-order.sh orders an operator's; both lead with the same four directories
# in the same order, so a launcher name resolves to the wrapper under /usr/local/bin in a session as in a wired shell.
# Read from the checkout, since the installed shim is 0550 root:SANDBOX_GROUP. The names the order decides on this host
# -- one under /usr/local/bin that /usr/sbin holds as another file -- are noted, so a run on each distribution shows
# which commands the order resolves to /usr/local.
section "path-order: the session PATH and the fragment's Tier 1 are one order"
crun_source="${REPO_ROOT}/src/opt/ai-tools/bin/ai-tools-run.sh"
fragment_source="${REPO_ROOT}/src/usr/local/lib/ai-tools/path-order.sh"
if [[ ! -r "${crun_source}" || ! -r "${fragment_source}" ]]; then
    skip "the session PATH order" "not a source checkout"
else
    # shellcheck disable=SC2016  # the shim's own text
    session_base="$(sed -n 's/^session_path="\(.*\):\${agent_executable_path%\/\*}"$/\1/p' "${crun_source}")"
    tier_one="$(sed -n 's/^    local candidate="\(.*\)"$/\1/p' "${fragment_source}")"
    tier_one_header="$(sed -n 's/^#   1  \([^ ]*\) .*always$/\1/p' "${fragment_source}")"
    if [[ -z "${session_base}" || -z "${tier_one}" ]]; then
        fail "the session PATH ('${session_base}') or the fragment's Tier 1 ('${tier_one}') is not where this reads it"
    elif [[ "${session_base}" == "${tier_one}" && "${tier_one_header}" == "${tier_one}" ]]; then
        pass "ai-tools-run's session PATH leads with path-order.sh's Tier 1, in its order (${tier_one})"
    else
        fail "the session PATH '${session_base}', the fragment's Tier 1 '${tier_one}' and its header '${tier_one_header}' differ"
    fi
    decided=""
    for local_entry in /usr/local/bin/*; do
        [[ -e "${local_entry}" ]] || continue
        system_entry="/usr/sbin/${local_entry##*/}"
        [[ -e "${system_entry}" && ! "${system_entry}" -ef "${local_entry}" ]] \
            && decided+="${decided:+, }${local_entry##*/} (${local_entry} over ${system_entry})"
    done
    note "names the session PATH resolves to /usr/local/bin over another file in /usr/sbin" "${decided:-none on this host}"
fi

finish
