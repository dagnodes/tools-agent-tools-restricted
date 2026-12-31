#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/project-permissions.sh
# Unit test for project-permissions.lib.sh: the ACL specification a claim grants, which ai-tools-setfacl applies,
# and the per-path checks the claim collects its drift and verifies its repairs with. What it pins, in order:
#   * the specification: the literal `ai-tools-setfacl` applies, `user:<operator>:rwx,group:<group>:rwx,other::---`,
#     so a change to the builder is a change to every claimed tree's grant; the numeric form the checks pass;
#     and the refusals that keep an identity from adding an entry of its own (a `,` or `:` in a name);
#   * the context and record grammar, where a malformed context is refused rather than read as an empty type;
#   * label_check and label_batch over canned `restorecon` output (a shell function stands in for the binary): each
#     way the output can be incomplete -- a malformed line at exit 0 with empty stderr, a record naming a path outside
#     the list, a path recorded twice, any stderr, a non-zero exit, a final line cut before its LF -- is asserted never
#     to read as a match, while the whole records such output carried keep their drift;
#   * lstat_outcomes over real paths: absence is ENOENT or ENOTDIR alone, an unsearchable ancestor is unknown,
#     a dangling symlink and a non-UTF-8 name exist, and a run whose output cannot be read makes every path unknown;
#   * the owner's permissions a claim copies into the mask, as a table, with the modes it refuses;
#   * the ACL reader and group_check: the mask limits the named entries and group:: alone (acl(5)), a named entry with
#     no mask, a duplicate and an incomplete set are unknown, and each postcondition -- owner, seal, group, setgid, each
#     entry in effect, the default set -- fails on its own; a real setfacl of the specification is the live control;
#   * the entry a mask a writer proposes gives a permission, as a table of ACL texts and over every case of one named
#     entry with the expected result computed apart from the library, with the walk's own write applied by setfacl
#     as the live control that the calculation names an entry where the write adds a bit to what it grants;
#   * the two tree readers over real ACLs: the entries an earlier claim wrote narrower than rwx, and the ACLs
#     the claim's scan reads, each refusing a path it could not reach and keeping the records read before it;
#   * the reader that answers for one directory at a time: one whole record for each path asked and none ahead of it,
#     its text the claim's reader's, and a path it does not read answered as unread in its place.
#
# It loads the CHECKOUT's library by path and prints it first, so a change in the checkout is what runs; the installed
# copy is covered by tests/integration/perms.sh and by tests/unit/setfacl.sh. Runs unprivileged; as root the EACCES
# and unwritable-directory cases skip, since root reads and writes through both.

# shellcheck disable=SC2154  # the output variables are assigned by the library's `printf -v` and namerefs
# shellcheck disable=SC2034  # the arrays handed to the library by name are read through its namerefs
# shellcheck disable=SC2015  # `check && pass || fail`: pass returns 0, so fail runs only on a failed check
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB="${ROOT}/src/usr/local/lib/ai-tools/project-permissions.lib.sh"
printf 'project-permissions: %s\n' "${LIB}"

section "project-permissions: the claim's ACL specification (unit)"
if [[ ! -r "${LIB}" ]]; then
    fail "library not readable at ${LIB}"; finish; exit
fi
# shellcheck source=SCRIPTDIR/../../src/usr/local/lib/ai-tools/project-permissions.lib.sh
source "${LIB}"

spec='unset'
if ai_tools_project_permissions__build_acl_specification spec alice ai-tools \
        && [[ "${spec}" == "user:alice:rwx,group:ai-tools:rwx,other::---" ]]; then
    pass "names: both named entries rwx and other::---, no mask entry"
else
    fail "names: got '${spec}'"
fi

spec='unset'
if ai_tools_project_permissions__build_acl_specification spec 1000 985 \
        && [[ "${spec}" == "user:1000:rwx,group:985:rwx,other::---" ]]; then
    pass "numeric ids: the form getfacl --numeric prints"
else
    fail "numeric ids: got '${spec}'"
fi

spec='unset'
if ai_tools_project_permissions__build_acl_specification spec first.last_name-2 ai-tools \
        && [[ "${spec}" == "user:first.last_name-2:rwx,group:ai-tools:rwx,other::---" ]]; then
    pass "a name with dot, underscore and hyphen is kept as given"
else
    fail "dot/underscore/hyphen name: got '${spec}'"
fi

for bad in "" "alice,user:mallory" "alice:rwx" "alice bob" "-alice" $'alice\nbob' "élise"; do
    spec='unset' rc=0
    ai_tools_project_permissions__build_acl_specification spec "${bad}" ai-tools || rc=$?
    if (( rc == 1 )) && [[ -z "${spec}" ]]; then
        pass "operator '$(printf '%q' "${bad}")' refused, variable emptied"
    else
        fail "operator '$(printf '%q' "${bad}")': rc=${rc}, spec='${spec}'"
    fi
    spec='unset' rc=0
    ai_tools_project_permissions__build_acl_specification spec alice "${bad}" || rc=$?
    if (( rc == 1 )) && [[ -z "${spec}" ]]; then
        pass "group '$(printf '%q' "${bad}")' refused, variable emptied"
    else
        fail "group '$(printf '%q' "${bad}")': rc=${rc}, spec='${spec}'"
    fi
done

rc=0
ai_tools_project_permissions__build_acl_specification 'bad-name' alice ai-tools || rc=$?
(( rc == 2 )) && pass "an invalid output-variable name returns 2" || fail "invalid variable name: rc=${rc}"

# The mask a claim gives a path is the owner's permissions, as a three-character string.
for pair in 755:rwx 750:rwx 2770:rwx 640:rw- 600:rw- 444:r-- 555:r-x 0:--- 7777:rwx 0300:-wx; do
    perms='unset'
    if ai_tools_project_permissions__get_owner_permissions perms "${pair%%:*}" && [[ "${perms}" == "${pair#*:}" ]]; then
        pass "owner permissions of ${pair%%:*} -> ${pair#*:}"
    else
        fail "owner permissions of ${pair%%:*}: got '${perms}', want ${pair#*:}"
    fi
done
for bad in "" 8 x7 12345 -1 "7 5"; do
    perms='unset' rc=0
    ai_tools_project_permissions__get_owner_permissions perms "${bad}" || rc=$?
    if (( rc == 1 )) && [[ -z "${perms}" ]]; then
        pass "owner permissions: mode '$(printf '%q' "${bad}")' refused, variable emptied"
    else
        fail "owner permissions: mode '$(printf '%q' "${bad}")': rc=${rc}, perms='${perms}'"
    fi
done
rc=0
ai_tools_project_permissions__get_owner_permissions 'bad-name' 755 || rc=$?
(( rc == 2 )) && pass "owner permissions: an invalid output-variable name returns 2" \
    || fail "owner permissions: invalid variable name: rc=${rc}"

# Sourcing twice is a no-op (the include guard), so a consumer that loads it directly and transitively does not abort
# under `set -e` on the readonly guard.
# shellcheck source=/dev/null
if ( source "${LIB}" && source "${LIB}" ); then
    pass "include guard: a second source is a no-op"
else
    fail "a second source failed"
fi

mktestdir
work="${TESTDIR}/work"
mkdir -p "${work}"

# ── SELinux label ─────────────────────────────────────────────────────────────────────────────────────────────────
# A context is held to user:role:type:level, the level carrying any categories, so a malformed pair cannot give two
# empty types that compare equal -- the case where a verifier would read `match` off a line it could not parse.
section "project-permissions: the context and record grammar (unit)"

for good in "system_u:object_r:ai_tools_project_t:s0" "unconfined_u:object_r:var_t:s0:c1,c2" \
        "u:r:t:s0-s0:c0.c1023"; do
    type_out='unset'
    if ai_tools_project_permissions__get_context_type type_out "${good}" && [[ -n "${type_out}" ]]; then
        pass "context '${good}' reads type '${type_out}'"
    else
        fail "context '${good}' refused"
    fi
done
for bad in "" "u:r:t" "u::t:s0" "u:r::s0" "u:r:t:" "u:r:t:s0 x" "u:r:t s:s0" $'u:r:t:s0\t'; do
    type_out='unset' rc=0
    ai_tools_project_permissions__get_context_type type_out "${bad}" || rc=$?
    if (( rc == 1 )) && [[ -z "${type_out}" ]]; then
        pass "context '$(printf '%q' "${bad}")' refused, type empty"
    else
        fail "context '$(printf '%q' "${bad}")': rc=${rc} type='${type_out}'"
    fi
done

ctx_home="unconfined_u:object_r:user_home_t:s0"
ctx_project="system_u:object_r:ai_tools_project_t:s0"
record_path='' record_from='' record_to=''
if ai_tools_project_permissions__parse_restorecon_record "Would relabel /p/name from a to b from ${ctx_home} to ${ctx_project}" \
        record_path record_from record_to \
        && [[ "${record_path}" == "/p/name from a to b" && "${record_from}" == user_home_t \
              && "${record_to}" == ai_tools_project_t ]]; then
    pass "a record whose path holds ' from ' and ' to ' splits from the right"
else
    fail "split: path='${record_path}' from='${record_from}' to='${record_to}'"
fi
for bad in "Would relabel /p from ${ctx_home}" "relabel /p from ${ctx_home} to ${ctx_project}" \
        "Would relabel  from ${ctx_home} to ${ctx_project}" "Would relabel /p from u::t:s0 to ${ctx_project}" \
        "Would relabel /p from ${ctx_home} to u:r::s0" "/p not reset as customized by admin to ${ctx_home}"; do
    record_path='x' rc=0
    ai_tools_project_permissions__parse_restorecon_record "${bad}" record_path record_from record_to || rc=$?
    if (( rc == 1 )) && [[ -z "${record_path}${record_from}${record_to}" ]]; then
        pass "record refused: '${bad}'"
    else
        fail "record accepted: '${bad}' (path='${record_path}')"
    fi
done

# restorecon is a shell function here: the library calls it by name, so the function wins over the binary. It prints
# the canned stdout and stderr the case set and exits with the status the case set, and records its arguments.
stub_out="${work}/stub.out" stub_err="${work}/stub.err" stub_args="${work}/stub.args"
stub_status=0
restorecon() {
    printf '%s\n' "$@" > "${stub_args}"
    cat -- "${stub_out}"
    cat -- "${stub_err}" >&2
    return "${stub_status}"
}
stub() {  # stub <status> <stdout> [<stderr>]
    stub_status="$1"
    printf '%s' "$2" > "${stub_out}"
    printf '%s' "${3:-}" > "${stub_err}"
}

section "project-permissions: label_check, the per-path test (unit)"
lc_is() {  # lc_is <what> <path> <want-outcome> [<want-from> <want-to>]
    local outcome from to
    ai_tools_project_permissions__check_label "$2" "${work}" outcome from to
    if [[ "${outcome}" == "$3" && "${from}" == "${4:-}" && "${to}" == "${5:-}" ]]; then
        pass "label_check: $1 -> $3"
    else
        fail "label_check: $1 -> ${outcome} (${from} -> ${to}), want $3"
    fi
}
stub 0 ""
lc_is "complete output, no record" /p/a match
if grep -qx -- -n "${stub_args}" && grep -qx -- -F "${stub_args}" && ! grep -qx -- -R "${stub_args}"; then
    pass "label_check asks for a forced, non-recursive dry run (-n -F, no -R)"
else
    fail "label_check arguments: $(tr '\n' ' ' < "${stub_args}")"
fi
stub 0 "Would relabel /p/a from unconfined_u:object_r:ai_tools_project_t:s0 to ${ctx_project}"$'\n'
lc_is "the SELinux user alone differs" /p/a match ai_tools_project_t ai_tools_project_t
stub 0 "Would relabel /p/a from ${ctx_home} to ${ctx_project}"$'\n'
lc_is "the type differs" /p/a drift user_home_t ai_tools_project_t
stub 0 "Would relabel /p/lf"$'\n'"name from ${ctx_home} to ${ctx_project}"$'\n'
lc_is "a name holding LF, its record over two lines" $'/p/lf\nname' drift user_home_t ai_tools_project_t
stub 0 "Would relabel /p/other from ${ctx_home} to ${ctx_project}"$'\n'
lc_is "a record naming another path" /p/a unknown
stub 0 "Would relabel /p/a from ${ctx_home} to ${ctx_project}"
lc_is "a record without its LF" /p/a unknown
stub 0 "Would relabel /p/a from u::t:s0 to ${ctx_project}"$'\n'
lc_is "a malformed context" /p/a unknown
stub 0 "" "restorecon: a warning"$'\n'
lc_is "empty stdout with stderr" /p/a unknown
stub 255 "" "restorecon: lstat(/p/a) failed: No such file or directory"$'\n'
lc_is "exit 255 for a missing path" /p/a unknown
stub 1 ""
lc_is "exit 1 with empty streams" /p/a unknown
# A NUL ends a shell read, so output carrying one would read as the part before it: a NUL-prefixed capture would read
# as empty, which is a match. The capture reader refuses it whole.
stub_nul() {  # stub_nul <status> <text-before-the-NUL> <text-after-it>
    stub_status="$1"
    { printf '%s' "$2"; printf '\0'; printf '%s' "$3"; } > "${stub_out}"
    : > "${stub_err}"
}
stub_nul 0 "" "Would relabel /p/a from ${ctx_home} to ${ctx_project}"$'\n'
lc_is "a capture opening with a NUL" /p/a unknown
stub_nul 0 "Would relabel /p/a from ${ctx_home} to ${ctx_project}"$'\n' "trailing"
lc_is "a record followed by a NUL" /p/a unknown

section "project-permissions: label_batch, the collection and verification batch (unit)"
batch_list="${work}/batch.list"
printf '%s\0' /p/a /p/b /p/c /p/d > "${batch_list}"
declare -A listed=([/p/a]=1 [/p/b]=1 [/p/c]=1 [/p/d]=1)
record_a="Would relabel /p/a from ${ctx_home} to ${ctx_project}"
record_b="Would relabel /p/b from unconfined_u:object_r:ai_tools_project_t:s0 to ${ctx_project}"
record_c="Would relabel /p/c from system_u:object_r:container_file_t:s0:c1,c2 to ${ctx_project}"
lb_is() {  # lb_is <what> <want-status> <want-drift-keys> [-i]
    local rc=0 keys
    local -A drift=()
    ai_tools_project_permissions__check_label_batch "${batch_list}" "${work}" listed drift "${4:-}" || rc=$?
    keys=""
    (( ${#drift[@]} )) && keys="$(printf '%s\n' "${!drift[@]}" | sort | tr '\n' ' ')"
    if (( rc == $2 )) && [[ "${keys}" == "$3" ]]; then
        pass "label_batch: $1 -> status ${rc}, drift [${keys% }]"
    else
        fail "label_batch: $1 -> status ${rc}, drift [${keys% }], want status $2, drift [${3% }]"
    fi
}
stub 0 "${record_a}"$'\n'"${record_b}"$'\n'"${record_c}"$'\n'
lb_is "complete output: two drifts, one user-only difference" 0 "/p/a /p/c "
if grep -qx -- -0 "${stub_args}" && grep -qx -- -F "${stub_args}" && ! grep -qx -- -i "${stub_args}"; then
    pass "label_batch reads a NUL list with -F and passes -i only when asked"
else
    fail "label_batch arguments: $(tr '\n' ' ' < "${stub_args}")"
fi
lb_is "the same with -i" 0 "/p/a /p/c " -i
grep -qx -- -i "${stub_args}" && pass "label_batch passes -i through" || fail "label_batch dropped -i"
stub 0 "${record_a}"$'\n'"restorecon: not a record"$'\n'
lb_is "a malformed line at exit 0 with empty stderr: never complete" 1 "/p/a "
stub 0 "${record_a}"$'\n'"Would relabel /p/b from u:r::s0 to ${ctx_project}"$'\n'
lb_is "a record whose context has an empty type" 1 "/p/a "
stub 1 "${record_a}"$'\n'"${record_c}"$'\n'
lb_is "two records, then exit 1: both kept, the rest unknown" 1 "/p/a /p/c "
stub 143 "${record_a}"$'\n'"Would relabel /p/c from ${ctx_home} to system_u:obj"
lb_is "a record and a half, exit 143: the partial one is not read" 1 "/p/a "
stub 0 "${record_a}"
lb_is "a single record without its LF" 1 ""
stub 0 "${record_a}"$'\n'"Would relabel /p/elsewhere from ${ctx_home} to ${ctx_project}"$'\n'
lb_is "a record naming a path outside the listed set" 1 "/p/a "
stub 0 "${record_a}"$'\n'"${record_a}"$'\n'
lb_is "one path recorded twice" 1 "/p/a "
stub 0 "${record_a}"$'\n' "restorecon: a warning"$'\n'
lb_is "any stderr" 1 "/p/a "
stub 255 "${record_a}"$'\n' "restorecon: lstat(/p/d) failed: No such file or directory"$'\n'
lb_is "exit 255 for a path removed before the batch" 1 "/p/a "
stub 0 ""
lb_is "empty output: every listed path matches" 0 ""
stub_nul 0 "" "${record_a}"$'\n'
lb_is "a capture opening with a NUL: never complete" 1 ""

section "project-permissions: the capture reader (unit)"
capture_is() {  # capture_is <what> <file> <want-status>
    local text='unset' rc=0
    _ai_tools_project_permissions__read_capture "$2" text || rc=$?
    if (( rc == $3 )) && { (( rc == 0 )) || [[ -z "${text}" ]]; }; then
        pass "read_capture: $1 -> ${rc}"
    else
        fail "read_capture: $1 -> ${rc} (text '${text}'), want $3"
    fi
}
printf 'two\nlines\n' > "${work}/capture.text"
capture_is "a whole capture" "${work}/capture.text" 0
: > "${work}/capture.empty"
capture_is "an empty capture" "${work}/capture.empty" 0
capture_is "a missing capture" "${work}/capture.missing" 1
printf 'a\0b' > "${work}/capture.nul"
capture_is "a capture holding a NUL" "${work}/capture.nul" 1
ln -s "${work}/capture.text" "${work}/capture.link"
capture_is "a capture that is a symlink" "${work}/capture.link" 1

# ── Absence ───────────────────────────────────────────────────────────────────────────────────────────────────────
section "project-permissions: lstat_outcomes, confirmed absence (unit)"
tree="${TESTDIR}/tree"
mkdir -p "${tree}/dir" "${tree}/locked"
: > "${tree}/file"; : > "${tree}/locked/inside"; : > "${tree}/"$'\xff'"name"
ln -s "${tree}/nowhere" "${tree}/dangling"
chmod 000 "${tree}/locked"
lstat_list="${work}/lstat.list"
printf '%s\0' "${tree}/file" "${tree}/dir" "${tree}/removed" "${tree}/file/child" "${tree}/dangling" \
    "${tree}/"$'\xff'"name" "${tree}/locked/inside" > "${lstat_list}"
declare -a lstat_got=()
ai_tools_project_permissions__read_lstat_outcomes "${lstat_list}" "${work}" lstat_got
lstat_want=(exists exists gone gone exists exists unknown)
if (( EUID == 0 )); then lstat_want[6]=exists; fi  # root searches a mode-000 directory anyway
for lstat_i in "${!lstat_want[@]}"; do
    lstat_label=(file directory removed "under a file (ENOTDIR)" "dangling symlink" "non-UTF-8 name" \
        "under an unsearchable directory")
    if [[ "${lstat_got[lstat_i]:-}" == "${lstat_want[lstat_i]}" ]]; then
        pass "lstat_outcomes: ${lstat_label[lstat_i]} -> ${lstat_want[lstat_i]}"
    else
        fail "lstat_outcomes: ${lstat_label[lstat_i]} -> ${lstat_got[lstat_i]:-<none>}, want ${lstat_want[lstat_i]}"
    fi
done
chmod 700 "${tree}/locked"
if (( EUID == 0 )); then
    skip "lstat_outcomes: EACCES" "root searches a mode-000 directory; run unprivileged to drive it"
fi

# The interpreter's run failing -- here its output cannot be written, since the work directory is read-only -- makes
# every entry unknown, whatever it could have looked up.
readonly_work="${TESTDIR}/readonly-work"
mkdir -p "${readonly_work}"; chmod 500 "${readonly_work}"
declare -a lstat_failed=()
ai_tools_project_permissions__read_lstat_outcomes "${lstat_list}" "${readonly_work}" lstat_failed
lstat_joined="$(printf '%s ' "${lstat_failed[@]}")"
if (( EUID != 0 )); then
    if [[ "${lstat_joined}" == "unknown unknown unknown unknown unknown unknown unknown " ]]; then
        pass "lstat_outcomes: a run whose output cannot be read makes every path unknown"
    else
        fail "lstat_outcomes with an unwritable work directory: ${lstat_joined}"
    fi
else
    skip "lstat_outcomes: a failed run" "root writes a mode-500 directory anyway"
fi
chmod 700 "${readonly_work}"
rc=0
ai_tools_project_permissions__read_lstat_outcomes "${work}/no-such-list" "${work}" lstat_failed || rc=$?
(( rc == 1 && ${#lstat_failed[@]} == 0 )) && pass "lstat_outcomes: an unreadable list returns 1, no outcome" \
    || fail "lstat_outcomes with no list: rc=${rc}, ${#lstat_failed[@]} outcome(s)"
# A list cut inside its last path names a path that was not listed, `${tree}/fil` for `${tree}/file`, which would read
# as gone; the cut list makes every entry unknown. The control is the same path ending in its NUL.
printf '%s\0%s' "${tree}/dir" "${tree}/fil" > "${work}/lstat-cut.list"
lstat_failed=()
ai_tools_project_permissions__read_lstat_outcomes "${work}/lstat-cut.list" "${work}" lstat_failed
lstat_joined="$(printf '%s ' "${lstat_failed[@]}")"
[[ "${lstat_joined}" == "unknown unknown " ]] \
    && pass "lstat_outcomes: a list whose last path does not end in a NUL makes every path unknown" \
    || fail "lstat_outcomes over an unterminated list: ${lstat_joined}"
printf '%s\0%s\0' "${tree}/dir" "${tree}/fil" > "${work}/lstat-cut.list"
ai_tools_project_permissions__read_lstat_outcomes "${work}/lstat-cut.list" "${work}" lstat_failed
lstat_joined="$(printf '%s ' "${lstat_failed[@]}")"
[[ "${lstat_joined}" == "exists gone " ]] \
    && pass "lstat_outcomes: control: the same list ending in its NUL reads exists and gone" \
    || fail "lstat_outcomes: control over a terminated list: ${lstat_joined}"

# ── Group and ACL ─────────────────────────────────────────────────────────────────────────────────────────────────
section "project-permissions: the ACL reader and the mask scope (acl(5)) (unit)"
declare -A acl_set=([user:]=rw- [user:1000]=rwx [group:]=rw- [group:985]=rwx [mask:]=-wx [other:]=r--)
effective_is() {  # effective_is <key> <want>
    local have
    ai_tools_project_permissions__get_effective_permissions have acl_set "$1"
    [[ "${have}" == "$2" ]] && pass "effective ${1}: ${2} under mask -wx" \
        || fail "effective ${1}: ${have}, want ${2}"
}
effective_is user: rw-
effective_is other: r--
effective_is user:1000 -wx
effective_is group: -w-
effective_is group:985 -wx
effective_is user:4242 ""

acl_fixture="${work}/acl.fixture"
acl_real="$(command -v getfacl)"
getfacl() { cat -- "${acl_fixture}"; }
acl_is() {  # acl_is <what> <want-status> <fixture-lines...>
    local what="$1" want="$2" rc=0
    local -A access=() default=()
    shift 2
    printf '%s\n' "$@" > "${acl_fixture}"
    ai_tools_project_permissions__read_acl /p "${work}" access default || rc=$?
    (( rc == want )) && pass "read_acl: ${what} -> ${want}" || fail "read_acl: ${what} -> ${rc}, want ${want}"
}
acl_is "minimal set" 0 user::rw- group::r-- other::---
acl_is "named entries with a mask, and a blank separator" 0 user::rw- user:1000:rw- group::r-- mask::rw- other::--- ""
acl_is "a named entry with no mask" 1 user::rw- user:1000:rw- group::r-- other::---
acl_is "a minimal default set beside a minimal access set" 0 user::rw- group::r-- other::--- \
    default:user::rwx default:group::r-x default:other::---
acl_is "default set: a named entry with no default mask" 1 user::rw- group::r-- other::--- \
    default:user::rwx default:user:1000:rwx default:group::r-x default:other::---
acl_is "a duplicate entry" 1 user::rw- user:1000:rw- user:1000:r-- group::r-- mask::rw- other::---
acl_is "a set missing other::" 1 user::rw- group::r--
acl_is "a default set missing group::" 1 user::rw- group::r-- other::--- default:user::rwx default:other::---
acl_is "a mask with a qualifier" 1 user::rw- group::r-- mask:5:rw- other::---
acl_is "a named entry by name, not number" 1 user::rw- user:alice:rw- group::r-- mask::rw- other::---
acl_is "an #effective: comment" 1 user::rw- "user:1000:rw-	#effective:r--" group::r-- mask::r-- other::---
getfacl() { return 1; }
acl_is "getfacl failing" 1
getfacl() { printf 'user::rw-\ngroup::r--\nother::---\n'; printf 'getfacl: a warning\n' >&2; }
acl_is "getfacl writing to stderr" 1

section "project-permissions: the entry a proposed mask gives a permission (unit)"
# find_entry_gaining_permissions over a table of ACL texts: the operator is uid 1000, the sandbox account uid 978
# and its group gid 977. Each row passes the access and default masks a writer proposes and names the entry
# the calculation returns, or the status where it names none (1) or cannot read (2).
gaining_is() {  # gaining_is <what> <access-mask> <default-mask> <want-status> <want-entry> <acl-line...>
    local what="$1" access_mask="$2" default_mask="$3" want_status="$4" want_entry="$5" got="unset" status=0
    shift 5
    ai_tools_project_permissions__find_entry_gaining_permissions got "$(printf '%s\n' "$@")" "${access_mask}" \
        "${default_mask}" 1000 978 977 "" || status=$?
    if (( status == want_status )) && [[ "${got}" == "${want_entry}" ]]; then
        pass "gaining entry: ${what} -> ${status}${got:+ (${got})}"
    else
        fail "gaining entry: ${what} -> ${status} '${got}', want ${want_status} '${want_entry}'"
    fi
}
gaining_is "a 640 file with another account's rw- entry under r--, the claim's rw-" rw- "" 0 "user:65534:rw-" \
    user::rw- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "a 640 file with another group's rw- entry under r--" rw- "" 0 "group:65534:rw-" \
    user::rw- group::r-- group:65534:rw- mask::r-- other::---
gaining_is "a 604 file with another account's rw- entry under ---" rw- "" 0 "user:65534:rw-" \
    user::rw- user:65534:rw- group::--- mask::--- other::r--
gaining_is "a 750 directory with another account's rwx entry under r-x" rwx rwx 0 "user:65534:rwx" \
    user::rwx user:65534:rwx group::r-x mask::r-x other::---
gaining_is "a directory whose default entry alone gains a bit" rwx rwx 0 "default:user:65534:rwx" \
    user::rwx group::r-x other::--- \
    default:user::rwx default:user:65534:rwx default:group::r-x default:mask::r-x default:other::---
gaining_is "a default group entry gaining a bit" rwx rwx 0 "default:group:65534:rw-" \
    user::rwx group::r-x other::--- \
    default:user::rwx default:group::r-x default:group:65534:rw- default:mask::r-x default:other::---
gaining_is "an owner-only file with another account's entry under ---" rw- "" 0 "user:65534:rw-" \
    user::rw- user:65534:rw- group::--- mask::--- other::---
gaining_is "the first of two entries that gain a bit" rw- "" 0 "user:65533:-w-" \
    user::rw- user:65533:-w- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "control: a 660 file whose entry is in effect already" rw- "" 1 "" \
    user::rw- user:65534:rw- group::rw- mask::rw- other::---
gaining_is "control: a 640 file with a read-only entry" rw- "" 1 "" \
    user::rw- user:65534:r-- group::r-- mask::r-- other::---
gaining_is "an entry holding a bit the proposed mask withholds" r-- "" 1 "" \
    user::r-- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "a default entry in effect already under its default mask" rwx rwx 1 "" \
    user::rwx group::--- other::--- \
    default:user::rwx default:user:65534:r-x default:group::--- default:mask::r-x default:other::---
gaining_is "the operator's own narrow entry" rw- "" 1 "" \
    user::rw- user:1000:rw- group::r-- mask::r-- other::---
gaining_is "the sandbox account's entry" rw- "" 1 "" \
    user::rw- user:978:rw- group::r-- mask::r-- other::---
gaining_is "the sandbox group's entry, access and default" rwx rwx 1 "" \
    user::rwx group::r-x group:977:rwx mask::r-x other::--- \
    default:user::rwx default:group::r-x default:group:977:rwx default:mask::r-x default:other::---
gaining_is "a path without a mask" rw- "" 1 "" user::rw- group::r-- other::r--
gaining_is "an entry beside a blank separator line" rw- "" 0 "user:65534:rw-" \
    user::rw- user:65534:rw- group::r-- mask::r-- other::--- ""
# A writer's own target decides: on a 0550 directory a named rwx entry under r-x keeps its bits under the claim's mask,
# the owner's r-x, and gains write under the handback's rwx.
gaining_is "a 0550 directory's rwx entry under r-x, the claim's r-x" r-x rwx 1 "" \
    user::r-x user:65534:rwx group::r-x mask::r-x other::---
gaining_is "the same directory, the handback's rwx" rwx "" 0 "user:65534:rwx" \
    user::r-x user:65534:rwx group::r-x mask::r-x other::---
gaining_is "a default entry, for a caller that writes no default" rwx "" 1 "" \
    user::rwx group::r-x other::--- \
    default:user::rwx default:user:65534:rwx default:group::r-x default:mask::r-x default:other::---
gaining_is "control: the same default entry under a default mask of ---" rwx --- 1 "" \
    user::rwx group::r-x other::--- \
    default:user::rwx default:user:65534:rwx default:group::r-x default:mask::r-x default:other::---
gaining_is "an entry in effect that the proposed mask narrows" rw- "" 1 "" \
    user::rw- user:65534:rwx group::r-- mask::rwx other::---
gaining_is "an entry losing read and gaining write" -w- "" 0 "user:65534:rw-" \
    user::rw- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "a named entry with no mask" rw- "" 2 "" user::rw- user:65534:rw- group::r-- other::---
gaining_is "a line that does not parse" rw- "" 2 "" user::rw- "user:nobody:rw-" group::r-- mask::r-- other::---
gaining_is "an #effective: comment" rw- "" 2 "" user::rw- "user:65534:rw-	#effective:r--" group::r-- mask::r-- other::---
gaining_is "the empty text" rw- "" 2 ""
gaining_is "an access mask that is not a triple" rwz "" 2 "" user::rw- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "an empty access mask" "" "" 2 "" user::rw- user:65534:rw- group::r-- mask::r-- other::---
gaining_is "a default mask that is not a triple" rw- rw 2 "" user::rw- user:65534:rw- group::r-- mask::r-- other::---

# Each identity that does not read, beside a valid ACL whose calculation answers 1 with every identity valid, so the 2
# comes from the identity alone. The exempt group's id given is left out as the sandbox group's is.
gaining_valid_acl="$(printf '%s\n' user::rw- group::r-- group:990:r-- mask::r-- other::---)"
gaining_by_ids() {  # gaining_by_ids <what> <want-status> <operator> <sandbox-uid> <sandbox-gid> <exempt-gid>
    local what="$1" want="$2" got="" status=0
    ai_tools_project_permissions__find_entry_gaining_permissions got "${gaining_valid_acl}" rw- "" "$3" "$4" "$5" "$6" \
        || status=$?
    (( status == want )) && pass "gaining entry: ${what} -> ${status}" \
        || fail "gaining entry: ${what} -> ${status} '${got}', want ${want}"
}
gaining_by_ids "control: every identity valid" 1 1000 978 977 ""
gaining_by_ids "an operator id that is not a number" 2 op 978 977 ""
gaining_by_ids "a sandbox account id that is not a number" 2 1000 sb 977 ""
gaining_by_ids "a sandbox group id that is not a number" 2 1000 978 sbg ""
gaining_by_ids "an empty sandbox group id" 2 1000 978 "" ""
gaining_by_ids "an exempt group id that is not a number" 2 1000 978 977 ops
gaining_status=0 gaining_got=""
ai_tools_project_permissions__find_entry_gaining_permissions gaining_got \
    "$(printf '%s\n' user::rw- group::r-- group:990:rw- mask::r-- other::---)" rw- "" 1000 978 977 990 \
    || gaining_status=$?
(( gaining_status == 1 )) && pass "gaining entry: the exempt group's entry, its id given -> 1" \
    || fail "gaining entry: the exempt group's entry, its id given -> ${gaining_status} '${gaining_got}'"
gaining_is "control: the same entry without an exempt group" rw- "" 0 "group:990:rw-" \
    user::rw- group::r-- group:990:rw- mask::r-- other::---
gaining_status=0
ai_tools_project_permissions__find_entry_gaining_permissions 'not a name' "${gaining_valid_acl}" rw- "" 1000 978 977 "" \
    || gaining_status=$?
(( gaining_status == 2 )) && pass "gaining entry: an output that is not a variable name -> 2" \
    || fail "gaining entry: an output that is not a variable name -> ${gaining_status}"

# The calculation over every case of one named entry: owner permissions, current mask and entry each over the eight
# triples, for a named user and a named group, in the access ACL and in the default one. The access case proposes
# the owner's permissions as the claim does; the default case proposes `rwx` and varies the owner, which must not change
# its answer. The expected result is computed here, apart from the library: the bits the entry holds that the proposed
# mask adds to the current one. Every case is asserted, a mismatch printing its inputs and both results, and each row
# then holds the number of gains to its count.
gaining_letters=(--- --x -w- -wx r-- r-x rw- rwx)
gaining_table_row() {  # gaining_table_row <access|default> <user|group> <want-gains>
    local acl_type="$1" tag="$2" want_gains="$3" text line want_status got status prefix="" proposed_default=""
    local -i owner mask entry gained gains=0 cases=0 mismatches=0
    [[ "${acl_type}" == default ]] && prefix=default: proposed_default=rwx
    for (( owner = 0; owner < 8; owner++ )); do
        for (( mask = 0; mask < 8; mask++ )); do
            for (( entry = 0; entry < 8; entry++ )); do
                line="${prefix}${tag}:5001:${gaining_letters[entry]}"
                if [[ "${acl_type}" == access ]]; then
                    text="user::${gaining_letters[owner]}"$'\n'"${line}"$'\n'"group::---"$'\n'"mask::${gaining_letters[mask]}"$'\n'"other::---"
                    gained=$(( entry & owner & ~mask & 7 ))
                else
                    text="user::rwx"$'\n'"group::---"$'\n'"other::---"$'\n'"default:user::rwx"$'\n'"${line}"
                    text+=$'\n'"default:group::---"$'\n'"default:mask::${gaining_letters[mask]}"$'\n'"default:other::---"
                    gained=$(( entry & 7 & ~mask ))
                fi
                want_status=1; (( gained == 0 )) || { want_status=0; gains+=1; }
                got="" status=0
                ai_tools_project_permissions__find_entry_gaining_permissions got "${text}" "${gaining_letters[owner]}" \
                    "${proposed_default}" 1000 978 977 "" || status=$?
                cases+=1
                if (( status != want_status )) || { (( want_status == 0 )) && [[ "${got}" != "${line}" ]]; } \
                        || { (( want_status == 1 )) && [[ -n "${got}" ]]; }; then
                    mismatches+=1
                    fail "gaining entry, case: ${acl_type} ${tag} owner ${gaining_letters[owner]} mask ${gaining_letters[mask]} entry ${gaining_letters[entry]} proposed ${gaining_letters[owner]}/${proposed_default:-none}: got ${status} '${got}', want ${want_status}"
                fi
            done
        done
    done
    if (( mismatches == 0 && cases == 512 && gains == want_gains )); then
        pass "gaining entry, table: ${acl_type} ${tag}: ${cases} cases, ${gains} gain a bit"
    else
        fail "gaining entry, table: ${acl_type} ${tag}: ${cases} cases, ${gains} gains (want 512, ${want_gains}), ${mismatches} mismatched"
    fi
}
gaining_table_row access user 169
gaining_table_row access group 169
gaining_table_row default user 296
gaining_table_row default group 296

# The live control: the write ai-tools-setfacl makes, applied by setfacl to a fixture of each named shape and of each
# control, and the entry's effective permissions read before and after. The calculation names an entry exactly
# where the write adds a bit to what that entry grants; a write that only narrows an entry is not a gain. This run's
# account and group stand in for the operator and the sandbox group, and uid 65533 for the other account.
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    live_gaining="${TESTDIR}/gaining-live" live_uid="$(id -u)" live_gid="$(id -g)"
    mkdir -p "${live_gaining}"
    effective_of() {  # effective_of <path> <entry-prefix>: the effective permissions getfacl prints for the entry
        local acl line=""
        acl="$(command getfacl -p -n -- "$1" 2>/dev/null)" || { printf '?'; return; }
        while IFS= read -r line; do [[ "${line}" == "$2:"* ]] && break; line=""; done <<< "${acl}"
        [[ -n "${line}" ]] || { printf '?'; return; }
        if [[ "${line}" == *"#effective:"* ]]; then printf '%s' "${line##*#effective:}"; else printf '%s' "${line##*:}"; fi
    }
    added_bits() {  # added_bits <before> <after>: the letters <after> holds that <before> does not, `-` elsewhere
        local index result=""
        for index in 0 1 2; do
            if [[ "${2:index:1}" != - && "${1:index:1}" == - ]]; then result+="${2:index:1}"; else result+=-; fi
        done
        printf '%s' "${result}"
    }
    live_gaining_case() {  # live_gaining_case <what> <type> <mode> <acl-modification> <entry-prefix> [expect-loss]
        local what="$1" type="$2" mode="$3" modification="$4" prefix="$5" expect_loss="${6:-}" path before after added
        local acl_text got="" status=0 owner_mask="" default_mask="" removed
        path="${live_gaining}/${what// /-}"
        if [[ "${type}" == d ]]; then mkdir "${path}"; default_mask=rwx; else : > "${path}"; fi
        chmod "${mode}" "${path}"
        if ! setfacl -n -m "${modification}" "${path}" 2>/dev/null; then
            fail "gaining entry, live: ${what}: setfacl refused the fixture's entry"; return
        fi
        before="$(effective_of "${path}" "${prefix}")"
        acl_text="$(command getfacl --absolute-names --omit-header --numeric --no-effective -- "${path}" 2>/dev/null)"
        ai_tools_project_permissions__get_owner_permissions owner_mask "$(stat -c '%a' -- "${path}")"
        ai_tools_project_permissions__find_entry_gaining_permissions got "${acl_text}" "${owner_mask}" "${default_mask}" \
            1 2 "${live_gid}" "" || status=$?
        setfacl -n -m "user:${live_uid}:rwx,group:${live_gid}:rwx,other::---,mask::${owner_mask}" "${path}"
        [[ "${type}" == d ]] && setfacl -d -m "user:${live_uid}:rwx,group:${live_gid}:rwx,other::---" "${path}"
        after="$(effective_of "${path}" "${prefix}")"
        added="$(added_bits "${before}" "${after}")"
        if [[ "${before}" == '?' || "${after}" == '?' ]]; then
            fail "gaining entry, live: ${what}: the entry's effective permissions did not read (${before} -> ${after})"
        elif [[ "${added}" != --- && "${status}" == 0 ]] || [[ "${added}" == --- && "${status}" == 1 ]]; then
            pass "gaining entry, live: ${what}: ${prefix} ${before} -> ${after}, added ${added}, calculation ${status}${got:+ (${got})}"
        else
            fail "gaining entry, live: ${what}: ${prefix} ${before} -> ${after}, added ${added}, but the calculation is ${status}${got:+ (${got})}"
        fi
        if [[ -n "${expect_loss}" ]]; then
            removed="$(added_bits "${after}" "${before}")"
            if [[ "${removed}" != --- ]]; then
                pass "gaining entry, live: ${what}: the write takes ${removed} away from the entry in effect"
            else
                fail "gaining entry, live: ${what}: the narrowing control lost no bit (${before} -> ${after}) -- it is not evidence"
            fi
        fi
    }
    if setfacl -m "u:65533:r--" "${live_gaining}" 2>/dev/null; then
        setfacl -b "${live_gaining}"
        live_gaining_case "640 file rw- entry" f 640 "u:65533:rw-,m::r--" "user:65533"
        live_gaining_case "604 file rw- entry" f 604 "u:65533:rw-,m::---" "user:65533"
        live_gaining_case "750 directory rwx entry" d 750 "u:65533:rwx,m::r-x" "user:65533"
        live_gaining_case "directory default rwx entry" d 750 "d:u:65533:rwx,d:m::r-x" "default:user:65533"
        live_gaining_case "control 660 file rw- entry" f 660 "u:65533:rw-,m::rw-" "user:65533"
        live_gaining_case "control 640 file r-- entry" f 640 "u:65533:r--,m::r--" "user:65533"
        live_gaining_case "control default entry in effect" d 750 "d:u:65533:r-x,d:m::r-x" "default:user:65533"
        # The narrowing control: a file chmod'ed 640 whose mask the fixture then sets to rwx, so it reads 670, holds
        # an rwx entry in effect; the walk's rw- takes execute away and does not add a bit, so the calculation answers 1
        # where a test of changed permissions would not, and the loss is asserted beside it.
        live_gaining_case "control 670 file (640 under an rwx mask) rwx entry narrowed" f 640 "u:65533:rwx,m::rwx" \
            "user:65533" expect-loss
    else
        skip "gaining entry, live" "setfacl refused an ACL on ${TESTDIR}"
    fi
else
    skip "gaining entry, live" "setfacl or getfacl not installed"
fi

section "project-permissions: the exempt group, one decision per path (unit)"
# get_exempt_group_id over a table of paths, compared by component against the clone area's one definition: the area's
# descendants take the operators group's id, the area itself, a sibling sharing its name as a prefix and a path
# elsewhere take none, and so does an id that is not one.
exempt_is() {  # exempt_is <what> <path> <operators-gid> <want>
    local got="unset"
    ai_tools_project_permissions__get_exempt_group_id got "$2" "$3"
    [[ "${got}" == "$4" ]] && pass "exempt group: $1 -> '${got}'" || fail "exempt group: $1 -> '${got}', want '$4'"
}
exempt_area="${AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT}"
[[ "${exempt_area}" == /var/opt/ai-tools/sandbox-projects ]] \
    && pass "exempt group: the clone area is /var/opt/ai-tools/sandbox-projects" \
    || fail "exempt group: the clone area reads '${exempt_area}'"
exempt_is "a clone under the area" "${exempt_area}/clone" 990 990
exempt_is "a file deep under the area" "${exempt_area}/clone/sub/file" 990 990
exempt_is "the area itself" "${exempt_area}" 990 ""
exempt_is "the area with a trailing slash" "${exempt_area}/" 990 ""
exempt_is "a sibling sharing the area's name as a prefix" "${exempt_area}-other/clone" 990 ""
exempt_is "the area's parent" "${exempt_area%/*}/clone" 990 ""
exempt_is "a path elsewhere" /home/op/project 990 ""
exempt_is "an operators group that did not resolve" "${exempt_area}/clone" "" ""
exempt_is "an operators group id that is not a number" "${exempt_area}/clone" ops ""
# The reader over a stubbed group database: a resolved group gives its id, and a group the database does not hold,
# or one whose id field is not a number, gives none with status 1.
exempt_read() {  # exempt_read <what> <getent-output|absent> <want-status> <want-id>
    local got="unset" status=0
    if [[ "$2" == absent ]]; then getent() { return 2; }; else getent() { printf '%s\n' "${exempt_entry}"; }; fi
    exempt_entry="$2"
    ai_tools_project_permissions__read_operators_group_id got || status=$?
    unset -f getent
    (( status == $3 )) && [[ "${got}" == "$4" ]] && pass "operators group id: $1 -> ${status} '${got}'" \
        || fail "operators group id: $1 -> ${status} '${got}', want $3 '$4'"
}
exempt_read "a resolved group" "ai-ops:x:990:op" 0 990
exempt_read "a group the database does not hold" absent 1 ""
exempt_read "an id field that is not a number" "ai-ops:x:ops:op" 1 ""

section "project-permissions: group_check, the repair's postconditions (unit)"
# The owner, group and mode come from the real fixture; its ACL from a canned getfacl. The fixture belongs to this run's
# account and group, which stand in for the sandbox account and the sandbox group; the operator is uid 4242.
gc_file="${TESTDIR}/gc-file" gc_dir="${TESTDIR}/gc-dir"
: > "${gc_file}"; chmod 0660 "${gc_file}"
mkdir -p "${gc_dir}"; chmod 2770 "${gc_dir}"
my_uid="$(stat -c '%u' "${gc_file}")" my_gid="$(stat -c '%g' "${gc_file}")"
op_uid=4242
# The state the walk leaves on a data file: both named entries written rwx, held at rw- by the mask.
good_access=(user::rw- "user:${op_uid}:rwx" group::rwx "group:${my_gid}:rwx" mask::rw- other::---)
good_dir_access=(user::rwx "user:${op_uid}:rwx" group::rwx "group:${my_gid}:rwx" mask::rwx other::---)
good_default=(default:user::rwx "default:user:${op_uid}:rwx" default:group::rwx "default:group:${my_gid}:rwx"
    default:mask::rwx default:other::---)
# group_check reads through a child process, so the stub and the fixture path it reads are exported to it.
getfacl() { cat -- "${acl_fixture}"; }
export -f getfacl
export acl_fixture
gc_is() {  # gc_is <what> <path> <want-outcome> <sandbox-uid> <sandbox-gid> <fixture-lines...>
    local what="$1" path="$2" want="$3" sandbox_uid="$4" sandbox_gid="$5" outcome detail
    shift 5
    printf '%s\n' "$@" > "${acl_fixture}"
    ai_tools_project_permissions__check_group "${path}" "${work}" "${op_uid}" "${sandbox_uid}" "${sandbox_gid}" "" \
        outcome detail
    if [[ "${outcome}" == "${want}" ]]; then
        pass "group_check: ${what} -> ${want}${detail:+ (${detail})}"
    else
        fail "group_check: ${what} -> ${outcome} (${detail}), want ${want}"
    fi
}
gc_is "a file carrying every entry" "${gc_file}" match "${my_uid}" "${my_gid}" "${good_access[@]}"
gc_is "a directory carrying every entry, default set included" "${gc_dir}" match "${my_uid}" "${my_gid}" \
    "${good_dir_access[@]}" "${good_default[@]}"
gc_is "the operator's entry missing" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    user::rw- "group:${my_gid}:rw-" group::rw- mask::rw- other::---
gc_is "the mask reduced to r--" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    user::rw- "user:${op_uid}:rwx" group::rw- "group:${my_gid}:rwx" mask::r-- other::---
gc_is "other:: r-- under mask -wx (the mask does not reach other::)" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    user::rw- "user:${op_uid}:rwx" group::rw- "group:${my_gid}:rwx" mask::rw- other::r--
gc_is "a named entry and no mask" "${gc_file}" unknown "${my_uid}" "${my_gid}" \
    user::rw- "user:${op_uid}:rw-" group::rw- "group:${my_gid}:rw-" other::---
gc_is "a directory with no default set" "${gc_dir}" drift "${my_uid}" "${my_gid}" "${good_dir_access[@]}"
gc_is "a directory whose default mask is r-x" "${gc_dir}" drift "${my_uid}" "${my_gid}" \
    "${good_dir_access[@]}" default:user::rwx "default:user:${op_uid}:rwx" default:group::rwx \
    "default:group:${my_gid}:rwx" default:mask::r-x default:other::---
chmod 0770 "${gc_file}"
gc_is "a file with an execute bit, its entries lacking x" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    user::rwx "user:${op_uid}:rw-" group::rwx "group:${my_gid}:rw-" mask::rw- other::---
chmod 0660 "${gc_file}"
# The entries a claim before the owner-permissions mask wrote on a file without an execute bit: rw- in effect,
# as the walk gives it, and drift, since the owner's later chmod g+x would not reach them.
gc_is "a file without an execute bit, its entries written rw- (an earlier claim's)" "${gc_file}" drift \
    "${my_uid}" "${my_gid}" user::rw- "user:${op_uid}:rw-" group::rw- "group:${my_gid}:rw-" mask::rw- other::---
# The defect state as it lands on disk: a recalculated mask of rwx is the mode's group bits, so the file reads 0670
# and the group x is the mask's, not an execute bit of the file. The named entries granting x in effect are drift.
rwx_on_data=(user::rw- "user:${op_uid}:rwx" group::rwx "group:${my_gid}:rwx" mask::rwx other::---)
chmod 0670 "${gc_file}"
gc_is "a 0670 data file whose named entries grant rwx in effect (an inherited execute)" "${gc_file}" drift \
    "${my_uid}" "${my_gid}" "${rwx_on_data[@]}"
chmod 0660 "${gc_file}"
gc_is "a 0660 file whose named entries grant rwx in effect" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    "${rwx_on_data[@]}"
# The state the walk leaves on a data file: both named entries rwx, held at rw- by the mask.
gc_is "a data file whose named entries are rwx under a rw- mask" "${gc_file}" match "${my_uid}" "${my_gid}" \
    user::rw- "user:${op_uid}:rwx" group::rwx "group:${my_gid}:rwx" mask::rw- other::---
# A read-only file: the walk holds the group class at the owner's r--, so a writable mask is drift.
chmod 0440 "${gc_file}"
gc_is "a 0440 file whose named entries are rwx under a r-- mask" "${gc_file}" match "${my_uid}" "${my_gid}" \
    user::r-- "user:${op_uid}:rwx" group::r-- "group:${my_gid}:rwx" mask::r-- other::---
chmod 0460 "${gc_file}"
gc_is "a 0460 file: the named entries grant write the owner lacks" "${gc_file}" drift "${my_uid}" "${my_gid}" \
    user::r-- "user:${op_uid}:rwx" group::r-- "group:${my_gid}:rwx" mask::rw- other::---
chmod 0660 "${gc_file}"
good_exec_access=(user::rwx "user:${op_uid}:rwx" group::rwx "group:${my_gid}:rwx" mask::rwx other::---)
chmod 0770 "${gc_file}"
gc_is "control: a 0770 file whose named entries grant rwx" "${gc_file}" match "${my_uid}" "${my_gid}" \
    "${good_exec_access[@]}"
chmod 0660 "${gc_file}"
gc_is "owned by a third account" "${gc_file}" drift 4343 "${my_gid}" "${good_access[@]}"
gc_is "in another group" "${gc_file}" drift "${my_uid}" 4343 "${good_access[@]}"
# A path holding another account's masked entry reads as drift naming the entry as observed, ahead of its group;
# the same entry in effect under the mask the walk writes is not one, and the path matches.
chmod 0640 "${gc_file}"
printf '%s\n' user::rw- user:65533:rw- group::r-- mask::r-- other::--- > "${acl_fixture}"
ai_tools_project_permissions__check_group "${gc_file}" "${work}" "${op_uid}" "${my_uid}" "${my_gid}" "" gc_outcome \
    gc_detail
if [[ "${gc_outcome}" == drift && "${gc_detail}" == *"has a conflicting ACL entry user:65533:rw-"* ]]; then
    pass "group_check: a file holding another account's masked entry -> drift (${gc_detail})"
else
    fail "group_check: a file holding another account's masked entry -> ${gc_outcome} (${gc_detail})"
fi
# The exempt group: the verification and the calculation the scan makes, given the same ACL and the group
# get_exempt_group_id gives for a path, answer alike, for a path inside the clone area and one outside it. The fixture's
# masked entry is gid 990's, standing in for the operators group.
printf '%s\n' user::rw- group::r-- group:990:rw- mask::r-- other::--- > "${acl_fixture}"
for exempt_case in inside outside unresolved; do
    exempt_gid="" exempt_operators=990 exempt_scan_status=0 exempt_scan_entry=""
    case "${exempt_case}" in
        inside) exempt_label="a path inside the clone area" ;;
        outside) exempt_label="a path outside the clone area" ;;
        *) exempt_label="a path inside the clone area, the operators group unresolved" ;;
    esac
    exempt_path="${AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT}/clone/file"
    [[ "${exempt_case}" == outside ]] && exempt_path=/srv/project/file
    [[ "${exempt_case}" == unresolved ]] && exempt_operators=""
    ai_tools_project_permissions__get_exempt_group_id exempt_gid "${exempt_path}" "${exempt_operators}"
    ai_tools_project_permissions__find_entry_gaining_permissions exempt_scan_entry "$(cat -- "${acl_fixture}")" rw- "" \
        "${op_uid}" "${my_uid}" "${my_gid}" "${exempt_gid}" || exempt_scan_status=$?
    ai_tools_project_permissions__check_group "${gc_file}" "${work}" "${op_uid}" "${my_uid}" "${my_gid}" "${exempt_gid}" \
        gc_outcome gc_detail
    exempt_verify_names=false
    [[ "${gc_detail}" == *"has a conflicting ACL entry group:990:rw-"* ]] && exempt_verify_names=true
    exempt_want=true; [[ "${exempt_case}" == inside ]] && exempt_want=false
    # Inside the area the verification passes over the entry and reaches its next check, the operator's entry
    # the fixture lacks, so the alternate verdict is that drift, named, and not any detail without the conflict.
    exempt_alternate="access: user:${op_uid}: is written as no entry, not rwx"
    if { (( exempt_scan_status == 0 )) && [[ "${exempt_want}" == true ]] && ${exempt_verify_names}; } \
            || { (( exempt_scan_status == 1 )) && [[ "${exempt_want}" == false ]] && [[ "${gc_outcome}" == drift \
                 && "${gc_detail}" == "${exempt_alternate}" ]]; }; then
        pass "exempt group, ${exempt_label}: the scan's calculation (${exempt_scan_status}) and the verification (${gc_outcome}) agree"
    else
        fail "exempt group, ${exempt_label}: scan ${exempt_scan_status} '${exempt_scan_entry}', verification ${gc_outcome} (${gc_detail})"
    fi
done
chmod 0660 "${gc_file}"
gc_is "control: another account's entry in effect under the walk's mask" "${gc_file}" match "${my_uid}" "${my_gid}" \
    user::rw- "user:${op_uid}:rwx" user:65533:rw- group::rw- "group:${my_gid}:rwx" mask::rw- other::---
chmod g-s "${gc_dir}"  # a numeric chmod keeps a directory's setgid bit
gc_is "a directory without setgid" "${gc_dir}" drift "${my_uid}" "${my_gid}" \
    "${good_dir_access[@]}" "${good_default[@]}"
chmod 2550 "${gc_dir}"
gc_is "a 2550 directory: access entries r-x in effect, the default set rwx" "${gc_dir}" match "${my_uid}" "${my_gid}" \
    user::r-x "user:${op_uid}:rwx" group::r-x "group:${my_gid}:rwx" mask::r-x other::--- "${good_default[@]}"
chmod 2770 "${gc_dir}"
chmod 0600 "${gc_file}"
gc_is "made owner-only" "${gc_file}" drift "${my_uid}" "${my_gid}" "${good_access[@]}"
chmod 0660 "${gc_file}"
ln -s "${gc_file}" "${TESTDIR}/gc-link"
gc_is "a symlink" "${TESTDIR}/gc-link" unknown "${my_uid}" "${my_gid}" "${good_access[@]}"
gc_is "a path that cannot be stat'ed" "${TESTDIR}/gc-missing" unknown "${my_uid}" "${my_gid}" "${good_access[@]}"
getfacl() { return 1; }
export -f getfacl
gc_is "getfacl failing" "${gc_file}" unknown "${my_uid}" "${my_gid}"

# The path swapped while it is read: getfacl here replaces the file with a symlink to another file carrying every entry
# before printing, so the owner and ACL read come from an object the path no longer names. The path's identity read
# again afterwards differs, which reads unknown.
gc_swap="${TESTDIR}/gc-swap" gc_other="${TESTDIR}/gc-other"
: > "${gc_swap}"; chmod 0660 "${gc_swap}"; : > "${gc_other}"; chmod 0660 "${gc_other}"
export gc_swap gc_other
getfacl() { rm -f -- "${gc_swap}"; ln -s -- "${gc_other}" "${gc_swap}"; cat -- "${acl_fixture}"; }
export -f getfacl
gc_is "a path swapped for a symlink while it is read" "${gc_swap}" unknown "${my_uid}" "${my_gid}" \
    "${good_access[@]}"
export -n gc_swap gc_other
if mkfifo "${TESTDIR}/gc-fifo" 2>/dev/null; then
    gc_is "a FIFO, reported without being opened" "${TESTDIR}/gc-fifo" unknown "${my_uid}" "${my_gid}" \
        "${good_access[@]}"
else
    skip "group_check over a FIFO" "mkfifo refused in ${TESTDIR}"
fi
unset -f getfacl
export -n acl_fixture

# The live cases: the specification applied with the real setfacl, the call shape ai-tools-setfacl makes on a regular
# file, and read back with the real getfacl. A file created under a default ACL inherits the named and group:: entries
# with x, held at r-- by the mask its create mode set; a plain `-m` of `rwX` resolves X from those entries
# and recalculates the mask to rwx, the defect, which must read as drift. The helper's `-n` call with an explicit mask
# is the control, and must read as a match.
assert_live_group_check_outcome() {  # assert_live_group_check_outcome <what> <path> <want-outcome>
    local live_outcome='' live_detail=''
    ai_tools_project_permissions__check_group "$2" "${work}" "${op_uid}" "${my_uid}" "${my_gid}" "" \
        live_outcome live_detail
    [[ "${live_outcome}" == "$3" ]] \
        && pass "group_check, live: $1 -> $3${live_detail:+ (${live_detail})}" \
        || fail "group_check, live: $1 -> ${live_outcome} (${live_detail}), want $3"
}
if [[ -n "${acl_real}" ]] && command -v setfacl >/dev/null 2>&1; then
    live_spec=''
    ai_tools_project_permissions__build_acl_specification live_spec "${op_uid}" "${my_gid}"
    live_area="${TESTDIR}/gc-live-area"
    mkdir -p "${live_area}"
    if setfacl -m "d:user:${op_uid}:rwx,d:group::rwx,d:group:${my_gid}:rwx,d:other::---" "${live_area}" 2>/dev/null; then
        live_new="${live_area}/new" live_old="${live_area}/old" live_exec="${live_area}/exec"
        # A default ACL replaces the umask at creation, so the 0640 a `projects create` README carries is set by chmod,
        # which sets the mask.
        : > "${live_new}"; : > "${live_old}"; : > "${live_exec}"
        chmod 0640 "${live_new}" "${live_old}"; chmod 0750 "${live_exec}"
        if [[ "$(stat -c '%a' "${live_new}")" == 640 ]] \
                && grep -qx "group::rwx[[:space:]]*#effective:r--" <<<"$(getfacl -p "${live_new}" 2>/dev/null)"; then
            pass "group_check, live: the fixture inherits group::rwx under a r-- mask"
        else
            fail "group_check, live: the fixture did not inherit group::rwx under a r-- mask -- the cases below are not evidence: $(getfacl -p "${live_new}" 2>/dev/null | tr '\n' ' ')"
        fi
        setfacl -m "user:${op_uid}:rwX,group:${my_gid}:rwX,other::---" "${live_old}"
        assert_live_group_check_outcome "a data file after a plain -m of rwX (the inherited execute, $(stat -c '%a' "${live_old}"))" \
            "${live_old}" drift
        setfacl -n -m "${live_spec},mask::rw-" "${live_new}"
        assert_live_group_check_outcome "a data file after the helper's rw- call ($(stat -c '%a' "${live_new}"))" "${live_new}" match
        setfacl -n -m "${live_spec},mask::rwx" "${live_exec}"
        assert_live_group_check_outcome "an executable after the helper's rwx call ($(stat -c '%a' "${live_exec}"))" "${live_exec}" match
        live_ro="${live_area}/readonly" live_ro_old="${live_area}/readonly-old"
        : > "${live_ro}"; : > "${live_ro_old}"; chmod 0444 "${live_ro}" "${live_ro_old}"
        setfacl -m "user:${op_uid}:rwX,group:${my_gid}:rwX,other::---" "${live_ro_old}"
        assert_live_group_check_outcome "a 0444 file after a plain -m of rwX (write the owner lacks, $(stat -c '%a' "${live_ro_old}"))" \
            "${live_ro_old}" drift
        setfacl -n -m "${live_spec},mask::r--" "${live_ro}"
        assert_live_group_check_outcome "a 0444 file after the helper's r-- call ($(stat -c '%a' "${live_ro}"))" "${live_ro}" match
        # The same comparison over a descriptor the caller holds, the read ai-tools-secrets makes after its change:
        # the outcomes of the path cases repeat through it, and a directory carrying the access grant and the setgid bit
        # with no default ACL is drift, the state a default write that returned 0 without writing leaves.
        assert_fd_group_check_outcome() {  # assert_fd_group_check_outcome <what> <path> <want-outcome>
            local fd_outcome='' fd_detail='' fd
            exec {fd}< "$2"
            ai_tools_project_permissions__check_group_fd "${fd}" "${work}" "${op_uid}" "${my_uid}" "${my_gid}" "" \
                fd_outcome fd_detail
            exec {fd}<&-
            [[ "${fd_outcome}" == "$3" ]] \
                && pass "group_check_fd: $1 -> $3${fd_detail:+ (${fd_detail})}" \
                || fail "group_check_fd: $1 -> ${fd_outcome} (${fd_detail}), want $3"
        }
        assert_fd_group_check_outcome "a data file after the helper's rw- call" "${live_new}" match
        assert_fd_group_check_outcome "a data file after a plain -m of rwX" "${live_old}" drift
        live_dir="${TESTDIR}/gc-live-dir"
        mkdir "${live_dir}"; chmod 0700 "${live_dir}"; chgrp "${my_gid}" "${live_dir}"; chmod g+s "${live_dir}"
        setfacl -n -m "${live_spec},mask::rwx" "${live_dir}"
        assert_fd_group_check_outcome "a directory without its default entries" "${live_dir}" drift
        setfacl -d -m "${live_spec}" "${live_dir}"
        assert_fd_group_check_outcome "control: the same directory with its default entries" "${live_dir}" match
        # A named entry for the sandbox account's own uid decides its access ahead of the group entry (acl(5)), so one
        # narrower than the grant is drift. This run's account stands in for the operator, and a uid no account holds
        # for the sandbox account, so the entry is a stand-in's: the comparison reads it, and no access is exercised.
        sandbox_stand_in=4243
        owner_spec=''
        ai_tools_project_permissions__build_acl_specification owner_spec "${my_uid}" "${my_gid}"
        for named_kind in file directory; do
            named_path="${TESTDIR}/gc-named-${named_kind}"
            if [[ "${named_kind}" == file ]]; then
                : > "${named_path}"; chmod 0600 "${named_path}"; chgrp "${my_gid}" "${named_path}"
                setfacl -n -m "${owner_spec},mask::rw-" "${named_path}"
            else
                mkdir "${named_path}"; chmod 0700 "${named_path}"; chgrp "${my_gid}" "${named_path}"
                chmod g+s "${named_path}"
                setfacl -d -m "${owner_spec}" "${named_path}"; setfacl -n -m "${owner_spec},mask::rwx" "${named_path}"
            fi
            for named_entry in none "u:${sandbox_stand_in}:--x" "d:u:${sandbox_stand_in}:---"; do
                [[ "${named_kind}" == directory || "${named_entry}" != d:* ]] || continue
                [[ "${named_entry}" == none ]] || setfacl -n -m "${named_entry}" "${named_path}"
                fd_outcome='' fd_detail=''
                exec {named_fd}< "${named_path}"
                ai_tools_project_permissions__check_group_fd "${named_fd}" "${work}" "${my_uid}" "${sandbox_stand_in}" \
                    "${my_gid}" "" fd_outcome fd_detail
                exec {named_fd}<&-
                want=drift; [[ "${named_entry}" != none ]] || want=match
                [[ "${fd_outcome}" == "${want}" ]] \
                    && pass "group_check_fd: a ${named_kind} with sandbox-account entry ${named_entry} -> ${want}${fd_detail:+ (${fd_detail})}" \
                    || fail "group_check_fd: a ${named_kind} with sandbox-account entry ${named_entry} -> ${fd_outcome} (${fd_detail}), want ${want}"
                [[ "${named_entry}" == none ]] || setfacl -n -x "${named_entry%:*}" "${named_path}"
            done
        done
        # The other owner: the directory is the sandbox account's (this run's account), and a stand-in uid is
        # the operator. Its owner entry decides its own access, so an access entry naming it is not read; a default
        # entry naming it is, since a child created under it can be the operator's.
        sandbox_owned="${TESTDIR}/gc-named-sandbox-owned" operator_stand_in=4244 sandbox_owned_spec=''
        ai_tools_project_permissions__build_acl_specification sandbox_owned_spec "${operator_stand_in}" "${my_gid}"
        mkdir "${sandbox_owned}"; chmod 0700 "${sandbox_owned}"; chgrp "${my_gid}" "${sandbox_owned}"
        chmod g+s "${sandbox_owned}"
        setfacl -d -m "${sandbox_owned_spec}" "${sandbox_owned}"
        setfacl -n -m "${sandbox_owned_spec},mask::rwx" "${sandbox_owned}"
        for named_entry in none "u:${my_uid}:--x" "d:u:${my_uid}:---"; do
            [[ "${named_entry}" == none ]] || setfacl -n -m "${named_entry}" "${sandbox_owned}"
            fd_outcome='' fd_detail=''
            exec {named_fd}< "${sandbox_owned}"
            ai_tools_project_permissions__check_group_fd "${named_fd}" "${work}" "${operator_stand_in}" "${my_uid}" \
                "${my_gid}" "" fd_outcome fd_detail
            exec {named_fd}<&-
            want=match; [[ "${named_entry}" != d:* ]] || want=drift
            [[ "${fd_outcome}" == "${want}" ]] \
                && pass "group_check_fd: a sandbox-owned directory with entry ${named_entry} -> ${want}${fd_detail:+ (${fd_detail})}" \
                || fail "group_check_fd: a sandbox-owned directory with entry ${named_entry} -> ${fd_outcome} (${fd_detail}), want ${want}"
            [[ "${named_entry}" == none ]] || setfacl -n -x "${named_entry%:*}" "${sandbox_owned}"
        done
        fd_outcome='' fd_detail=''
        ai_tools_project_permissions__check_group_fd 999 "${work}" "${op_uid}" "${my_uid}" "${my_gid}" "" \
            fd_outcome fd_detail
        [[ "${fd_outcome}" == unknown ]] \
            && pass "group_check_fd: a descriptor that is not open -> unknown (${fd_detail})" \
            || fail "group_check_fd: a descriptor that is not open -> ${fd_outcome}, want unknown"
    else
        skip "group_check live cases" "setfacl refused a default ACL on ${TESTDIR}"
    fi
else
    skip "group_check live cases" "setfacl or getfacl not installed"
fi

section "project-permissions: the entries an earlier claim wrote (unit, live)"
# Real ACLs set with setfacl and read back through the kernel's xattr: the reader lists a file whose operator or sandbox
# group entry is written narrower than rwx, in list order and with a line feed in a name kept whole, and does not list
# one written rwx under a rw- mask (the walk's state), one without an ACL, one carrying a narrow entry for another
# group, or a path removed after the listing. The reader decides from the object it opens, so a file another account
# holds is not a hit (driven with an operator id other than the file's owner), and neither is a listed name replaced
# by a symlink to a narrow file; a directory on the way swapped for a symlink, and a path outside the root, are reads
# the scan could not make. This run's account and group stand in for the operator and the sandbox group.
assert_narrow_acl_entry_paths() {  # assert_narrow_acl_entry_paths <what> <want-status> <want-hits> <operator-uid> <path...>
    local what="$1" want_status="$2" want_hits="$3" operator="$4" narrow_status=0 narrow_detail=""
    local -a narrow_hits=()
    shift 4
    printf '%s\0' "$@" > "${work}/narrow.list"
    ai_tools_project_permissions__find_paths_with_narrow_acl_entries "${work}/narrow.list" "${work}" "${ne}" \
        "${operator}" "${my_gid}" narrow_hits narrow_detail || narrow_status=$?
    local got_hits=""
    (( ${#narrow_hits[@]} == 0 )) || got_hits="$(printf '%q ' "${narrow_hits[@]}")"
    if (( narrow_status == want_status )) && [[ "${got_hits}" == "${want_hits}" ]]; then
        pass "narrow entries: ${what} -> status ${narrow_status}${narrow_detail:+ (${narrow_detail})}"
    else
        fail "narrow entries: ${what} -> status ${narrow_status} hits [${got_hits}] (${narrow_detail}), want ${want_status} [${want_hits}]"
    fi
}
if command -v setfacl >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]]; then
    ne="${TESTDIR}/narrow-entries"
    mkdir -p "${ne}"
    for ne_name in user-narrow group-narrow walked plain other-group "line
feed"; do : > "${ne}/${ne_name}"; chmod 0660 "${ne}/${ne_name}"; done
    if setfacl -m "u:${my_uid}:rw-,g:${my_gid}:rwx" "${ne}/user-narrow" 2>/dev/null; then
        setfacl -m "u:${my_uid}:rwx,g:${my_gid}:rw-" "${ne}/group-narrow"
        setfacl -n -m "u:${my_uid}:rwx,g:${my_gid}:rwx,m::rw-" "${ne}/walked"
        setfacl -m "g:65533:rw-" "${ne}/other-group"
        setfacl -m "u:${my_uid}:rw-,g:${my_gid}:rw-" "${ne}/line
feed"
        if grep -qx "group:${my_gid}:rwx[[:space:]]*#effective:rw-" \
                <<<"$(getfacl -p -n "${ne}/walked" 2>/dev/null)"; then
            pass "narrow entries: control: the walked file carries its entries rwx under a rw- mask"
        else
            fail "narrow entries: control: the walked file is not as set -- the cases below are not evidence: $(getfacl -p "${ne}/walked" 2>/dev/null | tr '\n' ' ')"
        fi
        assert_narrow_acl_entry_paths "a tree of each shape" 0 "$(printf '%q ' "${ne}/user-narrow" "${ne}/group-narrow" "${ne}/line
feed")" "${my_uid}" "${ne}/user-narrow" "${ne}/walked" "${ne}/plain" "${ne}/group-narrow" "${ne}/other-group" \
            "${ne}/gone" "${ne}/line
feed"
        assert_narrow_acl_entry_paths "an operator id that is not a number" 1 "" "op" "${ne}/user-narrow"
        assert_narrow_acl_entry_paths "a narrow file held by an account other than the operator" 0 "" 4242 "${ne}/user-narrow"
        mv "${ne}/plain" "${ne}/plain.aside"; ln -s user-narrow "${ne}/plain"
        assert_narrow_acl_entry_paths "a listed name replaced by a symlink to a narrow file" 0 "" "${my_uid}" "${ne}/plain"
        rm -f "${ne}/plain"; mv "${ne}/plain.aside" "${ne}/plain"
        # A directory on the way swapped for a symlink after the listing: the reader does not follow it to the narrow
        # file it points at, and reads the path as changed. The same path through the real directory is the control.
        mkdir -p "${ne}/sub" "${ne}/elsewhere"; : > "${ne}/sub/item"; : > "${ne}/elsewhere/item"
        chmod 0660 "${ne}/sub/item" "${ne}/elsewhere/item"
        setfacl -m "g:${my_gid}:rw-" "${ne}/sub/item" "${ne}/elsewhere/item"
        assert_narrow_acl_entry_paths "control: a narrow file reached through a real directory" 0 \
            "$(printf '%q ' "${ne}/sub/item")" "${my_uid}" "${ne}/sub/item"
        if grep -q "^group:${my_gid}:rw-" <<<"$(getfacl -p -n "${ne}/elsewhere/item" 2>/dev/null)"; then
            pass "narrow entries: control: the symlink's target carries the narrow entry"
        else
            fail "narrow entries: control: the symlink's target is not narrow -- the case below is not evidence"
        fi
        mv "${ne}/sub" "${ne}/sub.aside"; ln -s elsewhere "${ne}/sub"
        assert_narrow_acl_entry_paths "a directory on the way swapped for a symlink to a narrow file" 1 "" \
            "${my_uid}" "${ne}/sub/item"
        rm -f "${ne}/sub"; mv "${ne}/sub.aside" "${ne}/sub"
        # A narrow file outside the root, readable and eligible but for where it is.
        : > "${TESTDIR}/outside-the-root"; chmod 0660 "${TESTDIR}/outside-the-root"
        setfacl -m "g:${my_gid}:rw-" "${TESTDIR}/outside-the-root"
        assert_narrow_acl_entry_paths "a narrow file outside the root" 1 "" "${my_uid}" "${TESTDIR}/outside-the-root"
        # An owner-only file keeping an earlier claim's narrow entries, the state a `chmod 600` leaves, renamed
        # into a listed name: the walk leaves a sealed file alone, so the reader does not list it.
        : > "${ne}/sealed"; setfacl -m "g:${my_gid}:rw-" "${ne}/sealed"; chmod 0600 "${ne}/sealed"
        if grep -q "^group:${my_gid}:rw-" <<<"$(getfacl -p -n "${ne}/sealed" 2>/dev/null)"; then
            pass "narrow entries: control: the sealed file keeps its narrow entry under a --- mask"
        else
            fail "narrow entries: control: the sealed file lost its entry -- the case below is not evidence"
        fi
        assert_narrow_acl_entry_paths "an owner-only file carrying narrow entries" 0 "" "${my_uid}" "${ne}/sealed"
        if (( EUID != 0 )); then
            mkdir -p "${ne}/closed"; : > "${ne}/closed/inside"; chmod 0000 "${ne}/closed"
            assert_narrow_acl_entry_paths "a path whose ACL cannot be read, after a hit" 1 "$(printf '%q ' "${ne}/user-narrow")" \
                "${my_uid}" "${ne}/user-narrow" "${ne}/closed/inside"
            chmod 0700 "${ne}/closed"
        else
            skip "narrow entries: an unreadable path" "root reads through a closed directory"
        fi
        # A list cut inside its last path names a path that was not listed, so the reader does not read it, beside
        # the same path with its NUL as the control.
        printf '%s' "${ne}/user-narrow" > "${work}/narrow.list"
        narrow_status=0 narrow_detail=""; narrow_hits=()
        ai_tools_project_permissions__find_paths_with_narrow_acl_entries "${work}/narrow.list" "${work}" "${ne}" \
            "${my_uid}" "${my_gid}" narrow_hits narrow_detail || narrow_status=$?
        if (( narrow_status == 1 && ${#narrow_hits[@]} == 0 )) && [[ "${narrow_detail}" == *"ends inside a path"* ]]; then
            pass "narrow entries: a list whose last path does not end in a NUL -> status 1 (${narrow_detail})"
        else
            fail "narrow entries: an unterminated list -> status ${narrow_status} [${narrow_hits[*]:-}] (${narrow_detail})"
        fi
        assert_narrow_acl_entry_paths "control: the same path ending in its NUL" 0 "$(printf '%q ' "${ne}/user-narrow")" \
            "${my_uid}" "${ne}/user-narrow"
    else
        skip "narrow entries" "setfacl refused an ACL on ${TESTDIR}"
    fi
else
    skip "narrow entries" "setfacl or /usr/bin/python3 not installed"
fi

section "project-permissions: the ACLs the claim's scan reads (unit, live)"
# Real ACLs set with setfacl and read back through the kernel's xattr. The reader returns a record for each path
# the walk writes whose access or default ACL names another account or group, and for the root whatever it holds; each
# record's ACL text is the form find_entry_gaining_permissions reads, so the scan's verdict is the calculation's
# over the masks ai-tools-setfacl writes. A record whose text the calculation does not read shows as `unparsed`, apart
# from `none`, so a text that does not parse is not read as a path with no entry. This run's account stands
# in for the operator, uid 2 for the sandbox account, and this run's group for the sandbox group.
assert_acl_records() {  # assert_acl_records <what> <want-status> <want-records> <path...>
    local what="$1" want_status="$2" want_records="$3" read_status=0 read_detail="" index got="" entry=""
    local owner_mask default_mask entry_status
    local -a acl_records=()
    shift 3
    printf '%s\0' "$@" > "${work}/masked.list"
    ai_tools_project_permissions__read_project_acl_records "${work}/masked.list" "${work}" "${ma}" \
        "${scan_uid}" 2 "${scan_gid}" acl_records read_detail || read_status=$?
    for (( index = 0; index < ${#acl_records[@]}; index += 6 )); do
        entry=""
        if [[ "${acl_records[index]}" == acl ]]; then
            owner_mask="" default_mask="" entry_status=0
            [[ "${acl_records[index+2]}" == d ]] && default_mask=rwx
            ai_tools_project_permissions__get_owner_permissions owner_mask "${acl_records[index+3]}" || owner_mask=bad
            ai_tools_project_permissions__find_entry_gaining_permissions entry "${acl_records[index+5]}" "${owner_mask}" \
                "${default_mask}" "${scan_uid}" 2 "${scan_gid}" "" || entry_status=$?
            case "${entry_status}" in
                0) ;;
                1) entry="none" ;;
                *) entry="unparsed" ;;
            esac
        elif [[ "${acl_records[index]}" == skip ]]; then
            entry="${acl_records[index+5]}"
        fi
        got+="${acl_records[index]}:${acl_records[index+1]#"${ma}"}:${acl_records[index+2]}:${entry} "
    done
    if (( read_status == want_status )) && [[ "${got}" == "${want_records}" ]]; then
        pass "scan reader: ${what} -> status ${read_status} [${got}]${read_detail:+ (${read_detail})}"
    else
        fail "scan reader: ${what} -> status ${read_status} [${got}] (${read_detail}), want ${want_status} [${want_records}]"
    fi
}
if command -v setfacl >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]]; then
    ma="${TESTDIR}/masked-scan" scan_uid="$(id -u)" scan_gid="$(id -g)"
    mkdir -p "${ma}/defaults" "${ma}/sub"
    chmod 0750 "${ma}" "${ma}/defaults" "${ma}/sub"
    for ma_name in other-group plain operator-only sealed "line
feed"; do : > "${ma}/${ma_name}"; chmod 0640 "${ma}/${ma_name}"; done
    : > "${ma}/sub/inner"; chmod 0640 "${ma}/sub/inner"
    if setfacl -n -m "d:u:65533:rwx,d:m::r-x" "${ma}/defaults" 2>/dev/null; then
        setfacl -n -m "g:65533:rw-,m::r--" "${ma}/other-group"
        setfacl -n -m "u:${scan_uid}:rwx,m::r--" "${ma}/operator-only"
        setfacl -n -m "u:65533:rw-,m::---" "${ma}/sealed"; chmod 0600 "${ma}/sealed"
        setfacl -n -m "u:65533:rw-,m::r--" "${ma}/line
feed" "${ma}/sub/inner"
        assert_acl_records "a tree of each shape, the root first" 0 \
            "acl::d:none acl:/defaults:d:default:user:65533:rwx acl:/other-group:f:group:65533:rw- acl:/line
feed:f:user:65533:rw- " \
            "${ma}" "${ma}/defaults" "${ma}/other-group" "${ma}/plain" "${ma}/operator-only" "${ma}/sealed" \
            "${ma}/gone" "${ma}/line
feed"
        # Read with another sandbox group id, the file sits in a group other than the sandbox group, which the walk
        # writes all the same.
        scan_gid_saved="${scan_gid}" scan_gid=4243
        assert_acl_records "a file in a group other than the sandbox group" 0 "acl:/other-group:f:group:65533:rw- " \
            "${ma}/other-group"
        scan_gid="${scan_gid_saved}"
        # The file belongs to this run's account; read with another operator id, it is a path the walk does not write.
        scan_uid_saved="${scan_uid}" scan_uid=4242
        assert_acl_records "a path held by an account other than the operator and the sandbox account" 0 "" \
            "${ma}/other-group"
        # The root takes a record whatever it holds: one the walk does not write says why, so a reading without a record
        # of it is told from one that read it.
        assert_acl_records "a root held by another account takes a skip record" 0 "skip::d:owner " "${ma}"
        scan_uid="${scan_uid_saved}"
        chmod 0700 "${ma}"
        assert_acl_records "an owner-only root takes a skip record" 0 "skip::d:owner-only " "${ma}"
        chmod 0750 "${ma}"
        assert_acl_records "control: the open root takes its ACL record" 0 "acl::d:none " "${ma}"
        assert_acl_records "a child gone since the walk listed it is not a record" 0 "" "${ma}/gone"
        assert_acl_records "control: the same list with a child that is there" 0 "acl:/other-group:f:group:65533:rw- " \
            "${ma}/gone" "${ma}/other-group"
        scan_uid_saved="${scan_uid}" scan_uid=4242
        scan_uid=op
        assert_acl_records "an operator id that is not a number" 1 "" "${ma}"
        scan_uid="${scan_uid_saved}"
        mv "${ma}/sub" "${ma}/sub.aside"; ln -s sub.aside "${ma}/sub"
        assert_acl_records "a directory on the way swapped for a symlink, after a record" 1 \
            "acl:/other-group:f:group:65533:rw- unread:/sub/inner:: " "${ma}/other-group" "${ma}/sub/inner"
        rm -f "${ma}/sub"; mv "${ma}/sub.aside" "${ma}/sub"
        assert_acl_records "control: the same path through the real directory" 0 \
            "acl:/sub/inner:f:user:65533:rw- " "${ma}/sub/inner"
        assert_acl_records "a path outside the root" 1 "unread:${TESTDIR}/outside:: " "${TESTDIR}/outside"
        # A list cut inside its last path: the reader stops before its first record, and the stream does not hold an end
        # record. The control is the same path ending in its NUL, the list every assert_acl_records row writes.
        printf '%s' "${ma}/other-group" > "${work}/masked.list"
        cut_status=0 cut_detail=""; cut_records=()
        ai_tools_project_permissions__read_project_acl_records "${work}/masked.list" "${work}" "${ma}" "${scan_uid}" 2 \
            "${scan_gid}" cut_records cut_detail || cut_status=$?
        if (( cut_status == 1 && ${#cut_records[@]} == 0 )) && [[ "${cut_detail}" == *"ends inside a path"* ]]; then
            pass "scan reader: a list whose last path does not end in a NUL -> status 1 (${cut_detail})"
        else
            fail "scan reader: an unterminated list -> status ${cut_status} [${cut_records[*]:-}] (${cut_detail})"
        fi
        if (( EUID != 0 )); then
            mkdir -p "${ma}/closed"; : > "${ma}/closed/inside"; chmod 0000 "${ma}/closed"
            assert_acl_records "a path that does not open, after a record" 1 \
                "acl:/other-group:f:group:65533:rw- unread:/closed/inside:: " "${ma}/other-group" "${ma}/closed/inside"
            chmod 0700 "${ma}/closed"
        else
            skip "scan reader: a path that does not open" "root reads through a closed directory"
        fi
        # The `every` selection, the one clone opening reads: every listed directory and regular file takes a record,
        # an owner-only file, one held by another account and one without another account's entry among them, beside
        # the claim's selection over the same list as the control that leaves those out.
        printf '%s\0' "${ma}" "${ma}/plain" "${ma}/sealed" "${ma}/gone" > "${work}/every.list"
        every_status=0 every_detail=""; every_records=()
        ai_tools_project_permissions__read_tree_acl_records "${work}/every.list" "${work}" "${ma}" every_records \
            every_detail || every_status=$?
        every_got=""
        for (( index = 0; index < ${#every_records[@]}; index += 6 )); do
            every_got+="${every_records[index]}:${every_records[index+1]#"${ma}"}:${every_records[index+3]}:${every_records[index+4]} "
        done
        if (( every_status == 0 )) && [[ "${every_got}" == "acl::750:${scan_gid} acl:/plain:640:${scan_gid} acl:/sealed:600:${scan_gid} " ]]; then
            pass "tree reader: every listed path takes a record, the owner-only one included -> [${every_got}]"
        else
            fail "tree reader: status ${every_status} [${every_got}] (${every_detail})"
        fi
        assert_acl_records "control: the claim's selection over the same list leaves the plain and the sealed file out" 0 \
            "acl::d:none " "${ma}" "${ma}/plain" "${ma}/sealed" "${ma}/gone"
        # A read of the descriptor held that fails is not a path that is gone: the records program is run
        # with os.getxattr replaced for one path by a call failing ENOENT, and the path reads as unread, the stream
        # still ends in its end record, and the program exits 4. The same program with the real call is the control.
        records_run() {  # records_run <prelude> <path...>: the records program, the prelude run ahead of its body
            local prelude="$1" status=0 detail=""
            shift
            printf '%s\0' "$@" > "${work}/records.list"
            /usr/bin/python3 -I -c "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}${prelude}${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_ACL_RECORDS}" \
                "${ma}" "${scan_uid}" 2 "${scan_gid}" claim < "${work}/records.list" > "${work}/records.out" \
                2>/dev/null || status=$?
            run_records=()
            _ai_tools_project_permissions__read_record_capture "${work}/records.out" "$#" run_records detail \
                || status="${status}+capture"
            run_status="${status}"
        }
        failing_lookup='
_real_getxattr = os.getxattr
def _failing_getxattr(path, *arguments, **keywords):
    if os.readlink(path).endswith("/other-group"):
        raise OSError(errno.ENOENT, "a lookup that failed")
    return _real_getxattr(path, *arguments, **keywords)
os.getxattr = _failing_getxattr
'
        records_run "${failing_lookup}" "${ma}/other-group"
        if [[ "${run_status}" == 4 && "${run_records[0]:-}" == unread && "${run_records[5]:-}" == ENOENT ]]; then
            pass "scan reader: a read of the descriptor held that fails ENOENT reads as unread, exit 4, the stream whole"
        else
            fail "scan reader: a failed descriptor read: status ${run_status}, [${run_records[*]:-}]"
        fi
        records_run "" "${ma}/other-group"
        if [[ "${run_status}" == 0 && "${run_records[0]:-}" == acl ]]; then
            pass "scan reader: control: the same path with the real call reads as its ACL record"
        else
            fail "scan reader: control: status ${run_status}, [${run_records[*]:-}] -- the case above is not evidence"
        fi
    else
        skip "scan reader" "setfacl refused a default ACL on ${TESTDIR}"
    fi
else
    skip "scan reader" "setfacl or /usr/bin/python3 not installed"
fi

section "project-permissions: the reader that answers for one directory at a time (unit, live)"
# ai_tools_project_permissions__read_directory_acl_records over real directories: one record of seven fields for each
# path asked, in the order asked, with a path it does not read answered `unread` in its place. Each ACL text is compared
# with what getfacl prints for the directory and with the claim's reader's text, which one renderer writes, and its
# owner, group and mode with `stat`. A fixture does not make a read fail, so that case is driven with os.getxattr
# replaced, beside the same program with the real call.
read_directory_answers() {  # read_directory_answers <file>: its fields in answers; 1 where its last byte is not a NUL
    mapfile -d '' -t answers < "$1"
    [[ ! -s "$1" || "$(tail -c 1 -- "$1" | od -An -tx1)" == *00* ]]
}
ask_directories() {  # ask_directories <root> <prelude> <path...>: the records in answers, the reader's status in answer_status
    local root="$1" prelude="$2"
    shift 2
    printf '%s\0' "$@" > "${work}/directories.list"
    answers=() answer_status=0
    if [[ -z "${prelude}" ]]; then
        ( ai_tools_project_permissions__read_directory_acl_records "${root}" ) \
            < "${work}/directories.list" > "${work}/directories.out" 2>/dev/null || answer_status=$?
    else
        /usr/bin/python3 -I -c "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}${prelude}${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_DIRECTORY_ANSWERS}" \
            "${root}" < "${work}/directories.list" > "${work}/directories.out" 2>/dev/null || answer_status=$?
    fi
    read_directory_answers "${work}/directories.out" || answer_status=125
}
assert_directory_read() {  # assert_directory_read <what> <path>: an `acl` record holding what stat, getfacl and the claim's reader give
    local what="$1" path="$2" detail="" text="" expected=""
    local -a claim_records=()
    printf '%s\0' "${path}" > "${work}/claim.list"
    ai_tools_project_permissions__read_tree_acl_records "${work}/claim.list" "${work}" "${da}" claim_records detail || true
    text="$(getfacl --absolute-names --omit-header --numeric --no-effective -- "${path}" 2>/dev/null)" \
        || text="getfacl did not read it"
    expected="$(printf '%q ' acl "${path}" d "$(stat -c '%a' -- "${path}")" "$(stat -c '%u' -- "${path}")" \
        "$(stat -c '%g' -- "${path}")" "${text}")"
    ask_directories "${da}" "" "${path}"
    if (( answer_status == 0 && ${#answers[@]} == 7 )) && [[ "$(printf '%q ' "${answers[@]}")" == "${expected}" \
            && "${claim_records[5]:-}" == "${text}" ]]; then
        pass "directory reader: ${what} -> its mode, owner, group and ACL, as stat, getfacl and the claim's reader give them"
    else
        fail "directory reader: ${what} -> status ${answer_status} [$(printf '%q ' "${answers[@]:-}")], want [${expected}]; the claim's reader: [$(printf '%q' "${claim_records[5]:-}")] ${detail}"
    fi
}
assert_directory_unread() {  # assert_directory_unread <what> <reason> <root> <prelude> <path>
    ask_directories "$3" "$4" "$5"
    if (( answer_status == 0 && ${#answers[@]} == 7 )) && [[ "${answers[0]}" == unread && "${answers[1]}" == "$5" \
            && -z "${answers[2]}${answers[3]}${answers[4]}${answers[5]}" && "${answers[6]}" == "$2" ]]; then
        pass "directory reader: $1 -> unread ($2)"
    else
        fail "directory reader: $1 -> status ${answer_status} [$(printf '%q ' "${answers[@]:-}")], want unread ($2)"
    fi
}
if command -v setfacl >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]]; then
    da="${TESTDIR}/directory-answers"
    mkdir -p "${da}/plain" "${da}/moved" "${da}/named" "${da}/defaults" "${da}/real/inside" "${da}/"$'\xff\xc3' \
        "${da}/longest" "${da}/too-long"
    : > "${da}/file"; ln -s plain "${da}/link"; ln -s real "${da}/linked"
    ln -s directory-answers "${TESTDIR}/directory-answers-link"
    chmod 2770 "${da}" "${da}/plain"; chmod 0750 "${da}/moved"
    # The texts at the limit and one character past it: 202 entries of 20 characters, one of 15 or of 16, and the 41
    # characters of the base entries and the mask.
    { printf 'user::rwx\ngroup::rwx\nmask::rwx\nother::---\n'
      for (( index = 0; index < 202; index++ )); do printf 'user:%d:rwx\n' "$(( 4000000001 + index ))"; done
    } > "${work}/long.acl"
    long_acls=false
    if { cat "${work}/long.acl"; printf 'user:12345:rwx\n'; } | setfacl -n -M - "${da}/longest" 2>/dev/null \
            && { cat "${work}/long.acl"; printf 'user:123456:rwx\n'; } | setfacl -n -M - "${da}/too-long" 2>/dev/null; then
        long_acls=true
    fi
    if setfacl -n -m "d:u:65533:rwx,d:m::r-x" "${da}/defaults" 2>/dev/null; then
        printf '%s\0' unread "${da}/plain" "" "" "" "" > "${work}/cut.out"; printf 'EIO' >> "${work}/cut.out"
        if ! read_directory_answers "${work}/cut.out" && (( ${#answers[@]} == 7 )); then
            pass "directory reader: control: a record of seven fields whose last has no NUL is not read as whole"
        else
            fail "directory reader: control: a cut record reads as whole, ${#answers[@]} fields -- the rows below are not evidence"
        fi
        setfacl -n -m "u:65533:rwx,g:65533:r-x,m::r-x" "${da}/named"
        assert_directory_read "the root itself" "${da}"
        assert_directory_read "a directory without an ACL" "${da}/plain"
        assert_directory_read "a directory at another mode" "${da}/moved"
        assert_directory_read "an access ACL with named entries under a narrower mask" "${da}/named"
        assert_directory_read "a default ACL with a named entry, where the access ACL has none" "${da}/defaults"
        if [[ "${answers[6]:-}" == *$'\n'"default:user:65533:rwx"* && "${answers[6]:-}" == *$'\n'"default:mask::r-x"* ]]; then
            pass "directory reader: the default entry and its narrower mask are in the text"
        else
            fail "directory reader: the default entries are not in the text: $(printf '%q' "${answers[6]:-}")"
        fi
        assert_directory_read "a name that is not UTF-8" "${da}/"$'\xff\xc3'
        if ${long_acls}; then
            assert_directory_read "an ACL text at the length limit" "${da}/longest"
            if (( ${#answers[6]} == 4096 )); then
                pass "directory reader: control: that text is 4096 characters"
            else
                fail "directory reader: control: the text is ${#answers[6]} characters, not 4096 -- the limit rows are not evidence"
            fi
            assert_directory_unread "an ACL text one character past the limit" \
                "the ACL text is longer than 4096 characters" "${da}" "" "${da}/too-long"
        else
            skip "directory reader: the ACL text's length limit" "${TESTDIR} does not hold an ACL of 203 named entries"
        fi
        assert_directory_unread "an absent path" ENOENT "${da}" "" "${da}/gone"
        assert_directory_unread "a file" ENOTDIR "${da}" "" "${da}/file"
        assert_directory_unread "a symlink to a directory" ENOTDIR "${da}" "" "${da}/link"
        assert_directory_unread "a path through a symlinked ancestor" ENOTDIR "${da}" "" "${da}/linked/inside"
        assert_directory_read "control: the same directory through its real ancestor" "${da}/real/inside"
        assert_directory_unread "a path outside the root" "not under the project root" "${da}" "" "${TESTDIR}/outside"
        assert_directory_unread "a path that leaves the root through .." "not a plain path under the project root" \
            "${da}" "" "${da}/../directory-answers/plain"
        assert_directory_unread "a root whose ancestor is a symlink" "the kernel names another path for the directory opened" \
            "${TESTDIR}/directory-answers-link/plain" "" "${TESTDIR}/directory-answers-link/plain"
        if (( EUID != 0 )); then
            mkdir -p "${da}/no-read"; chmod 0300 "${da}/no-read"
            assert_directory_unread "a directory the caller may search and not read" EACCES "${da}" "" "${da}/no-read"
            chmod 0700 "${da}/no-read"
        else
            skip "directory reader: a directory the caller may not read" "root reads any directory"
        fi
        # Each ACL value whose read fails, and each that does not decode, with the call replaced for that value alone.
        for value in access default; do
            replaced_call='
_real_getxattr = os.getxattr
def _replaced_getxattr(target, name, *arguments, **keywords):
    if name == "system.posix_acl_'"${value}"'":
        REPLACEMENT
    return _real_getxattr(target, name, *arguments, **keywords)
os.getxattr = _replaced_getxattr
'
            assert_directory_unread "the ${value} ACL's read fails" EIO "${da}" \
                "${replaced_call/REPLACEMENT/raise OSError(errno.EIO, \"a read that failed\")}" "${da}/defaults"
            assert_directory_unread "the ${value} ACL does not decode" "the ACL does not decode" "${da}" \
                "${replaced_call/REPLACEMENT/return b\"\\x03\\x00\\x00\\x00\"}" "${da}/defaults"
        done
        ask_directories "${da}" $'\n' "${da}/defaults"
        if [[ "${answer_status}:${answers[0]:-}" == 0:acl ]]; then
            pass "directory reader: control: the same program with the real call reads the directory"
        else
            fail "directory reader: control: status ${answer_status} [${answers[*]:-}] -- the replaced calls are not evidence"
        fi
        # A directory renamed, with another put at its path, while its ACL is read: the facts read are the first one's.
        mkdir "${da}/replaced"
        assert_directory_unread "a directory replaced during the read of its ACL" \
            "the kernel names another path for the directory opened" "${da}" '
_real_getxattr = os.getxattr
def _replacing_getxattr(target, name, *arguments, **keywords):
    path = root + b"/replaced"
    if not os.path.exists(path + b".aside"):
        os.rename(path, path + b".aside")
        os.mkdir(path, 0o700)
    return _real_getxattr(target, name, *arguments, **keywords)
os.getxattr = _replacing_getxattr
' "${da}/replaced"
        if [[ -d "${da}/replaced.aside" && "$(stat -c '%a' "${da}/replaced")" == *700 ]]; then
            pass "directory reader: control: the replacement took place during that read"
        else
            fail "directory reader: control: the directory was not replaced -- the case above is not evidence"
        fi
        assert_directory_read "control: the directory at that path, once it is not replaced during the read" "${da}/replaced"
        # Several requests: each takes one record, in order, and a request cut before its NUL takes none.
        ask_directories "${da}" "" "${da}/plain" "${da}/gone" "${da}/named" "${da}/plain"
        if (( answer_status == 0 && ${#answers[@]} == 28 )) && [[ "${answers[0]} ${answers[7]} ${answers[14]} ${answers[21]}" \
                == "acl unread acl acl" && "${answers[8]}" == "${da}/gone" && "${answers[15]}" == "${da}/named" ]]; then
            pass "directory reader: four requests take four records in the order asked, one path asked twice among them"
        else
            fail "directory reader: four requests: status ${answer_status}, ${#answers[@]} fields [${answers[*]:-}]"
        fi
        cut_status=0
        printf '%s\0%s' "${da}/plain" "${da}/named" \
            | ( ai_tools_project_permissions__read_directory_acl_records "${da}" ) > "${work}/directories.out" 2>/dev/null \
            || cut_status=$?
        read_directory_answers "${work}/directories.out" || cut_status=125
        if (( cut_status == 0 && ${#answers[@]} == 7 )) && [[ "${answers[1]}" == "${da}/plain" ]]; then
            pass "directory reader: a request cut before its NUL is not answered, the one ahead of it is"
        else
            fail "directory reader: a cut request: status ${cut_status} [${answers[*]:-}]"
        fi
        for root in "${da}/gone" "${da}/file" "${TESTDIR}/directory-answers-link"; do
            ask_directories "${root}" "" "${root}"
            if (( answer_status != 0 && ${#answers[@]} == 0 )); then
                pass "directory reader: a root that does not open (${root##*/}) ends it at ${answer_status} without an answer"
            else
                fail "directory reader: the root ${root##*/}: status ${answer_status} [${answers[*]:-}]"
            fi
        done
        # As a coprocess, the form a walk runs it in: an answer follows its request and none comes ahead of it,
        # which the next request's answer shows too, since it would be read in that one's place; a root renamed since
        # the reader started is not answered for, and the reader ends at 0 once its stdin is closed.
        read_answer() {  # read_answer: one record from the coprocess into answers, a minute a field at most
            local field
            answers=()
            while (( ${#answers[@]} < 7 )); do
                IFS= LC_ALL=C read -r -d '' -t 60 -u "${answers_fd}" field || return 1
                answers+=("${field}")
            done
        }
        is_answer_pipe_quiet() {  # is_answer_pipe_quiet: no byte arrives within 0.3 seconds
            local byte quiet_status=0
            IFS= LC_ALL=C read -r -d '' -n 1 -t 0.3 -u "${answers_fd}" byte || quiet_status=$?
            (( quiet_status > 128 ))
        }
        coproc DIRECTORY_READER { ai_tools_project_permissions__read_directory_acl_records "${da}"; }
        reader_pid="${DIRECTORY_READER_PID}" reader_stdout="${DIRECTORY_READER[0]}" reader_stdin="${DIRECTORY_READER[1]}"
        exec {answers_fd}<&"${reader_stdout}" {requests_fd}>&"${reader_stdin}"
        exec {reader_stdout}<&- {reader_stdin}>&-
        exchange=""
        ! is_answer_pipe_quiet || exchange+="quiet "
        for request in "${da}/plain" "${da}/named"; do
            printf '%s\0' "${request}" >&"${requests_fd}"
            read_answer && exchange+="${answers[0]}:${answers[1]##*/} " || exchange+="none "
            ! is_answer_pipe_quiet || exchange+="quiet "
        done
        if [[ "${exchange}" == "quiet acl:plain quiet acl:named quiet " ]]; then
            pass "directory reader: as a coprocess, each request takes its answer and no answer comes ahead of one"
        else
            fail "directory reader: as a coprocess: [${exchange}]"
        fi
        mv "${da}" "${da}.aside"; mkdir -p "${da}/plain"
        printf '%s\0' "${da}/plain" >&"${requests_fd}"
        if read_answer && [[ "${answers[0]}:${answers[6]}" == "unread:the kernel names another path for the directory opened" ]]; then
            pass "directory reader: a directory under a root renamed since the start is not answered for at its former path"
        else
            fail "directory reader: under a renamed root: [${answers[*]:-}]"
        fi
        rm -rf "${da}"; mv "${da}.aside" "${da}"
        printf '%s\0' "${da}/plain" >&"${requests_fd}"
        if read_answer && [[ "${answers[0]}" == acl ]]; then
            pass "directory reader: control: the same request once the root has its name again"
        else
            fail "directory reader: control: the root back at its name: [${answers[*]:-}] -- the case above is not evidence"
        fi
        exec {requests_fd}>&-
        reader_status=0; wait "${reader_pid}" || reader_status=$?
        exec {answers_fd}<&-
        if (( reader_status == 0 )); then
            pass "directory reader: it ends at 0 once its stdin is closed"
        else
            fail "directory reader: it ended at ${reader_status} once its stdin was closed"
        fi
    else
        skip "directory reader" "setfacl refused an ACL on ${TESTDIR}"
    fi
else
    skip "directory reader" "setfacl or /usr/bin/python3 not installed"
fi

section "project-permissions: the records stream's end, and a decoded ACL's validation (unit)"
# _ai_tools_project_permissions__read_record_capture over crafted streams: a whole stream ends in an `end` record
# counting the records before it and the paths listed; a stream short of it, one whose counts differ, one cut inside
# a record, and a capture that does not read are each incomplete, with the whole records before the cut kept.
capture_is() {  # capture_is <what> <file> <listed-count> <want-status> <want-records>
    local status=0 detail="" got=""
    local -a records=()
    _ai_tools_project_permissions__read_record_capture "$2" "$3" records detail || status=$?
    got="${records[*]:-}"
    if (( status == $4 )) && [[ "${got}" == "$5" ]]; then
        pass "records stream: $1 -> ${status} [${got}]${detail:+ (${detail})}"
    else
        fail "records stream: $1 -> ${status} [${got}] (${detail}), want $4 [$5]"
    fi
}
record_stream() { printf '%s\0' "$@" > "${work}/stream"; }
record_stream acl /p/a f 640 10 "user::rw-" end 1 2 "" "" ""
capture_is "a whole stream" "${work}/stream" 2 0 "acl /p/a f 640 10 user::rw-"
record_stream acl /p/a f 640 10 "user::rw-"
capture_is "a stream short of its end record" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
record_stream acl /p/a f 640 10 "user::rw-" end 1 3 "" "" ""
capture_is "an end record counting another number of paths" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
record_stream acl /p/a f 640 10 "user::rw-" end 2 2 "" "" ""
capture_is "an end record counting another number of records" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
record_stream acl /p/a f 640 10 "user::rw-" end 1 2 "" ""
capture_is "a stream whose end record is a field short" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
record_stream acl /p/a f 640 10 "user::rw-" unread /p/b f
capture_is "a stream cut inside a record" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
# The last field cut short leaves five fields, the last without its NUL: the record goes with it.
record_stream acl /p/a f 640 10 "user::rw-" acl /p/b f 640 10; printf 'user::r' >> "${work}/stream"
capture_is "a stream cut inside its last field" "${work}/stream" 2 1 "acl /p/a f 640 10 user::rw-"
capture_is "a capture that does not read" "${work}/no-such-stream" 2 1 ""

# _ai_tools_project_permissions__read_narrow_capture over crafted streams: the narrow reader's hits end in an `end`
# record counting them and the paths listed, and a stream short of it, cut inside it or inside a hit, or counting
# otherwise is incomplete, with the whole hits before the cut kept.
narrow_capture_is() {  # narrow_capture_is <what> <file> <listed-count> <want-status> <want-paths>
    local status=0 detail="" got=""
    local -a paths=()
    _ai_tools_project_permissions__read_narrow_capture "$2" "$3" paths detail || status=$?
    got="${paths[*]:-}"
    if (( status == $4 )) && [[ "${got}" == "$5" ]]; then
        pass "narrow stream: $1 -> ${status} [${got}]${detail:+ (${detail})}"
    else
        fail "narrow stream: $1 -> ${status} [${got}] (${detail}), want $4 [$5]"
    fi
}
record_stream /p/a end 1 2
narrow_capture_is "a whole stream" "${work}/stream" 2 0 "/p/a"
record_stream end 0 2
narrow_capture_is "a whole stream without a hit" "${work}/stream" 2 0 ""
record_stream /p/a
narrow_capture_is "a stream short of its end record" "${work}/stream" 2 1 "/p/a"
record_stream /p/a end 1
narrow_capture_is "a stream cut inside its end record" "${work}/stream" 2 1 "/p/a"
record_stream /p/a end 2 2
narrow_capture_is "an end record counting another number of hits" "${work}/stream" 2 1 "/p/a"
record_stream /p/a end 1 3
narrow_capture_is "an end record counting another number of paths" "${work}/stream" 2 1 "/p/a"
record_stream /p/a; printf '/p/b' >> "${work}/stream"
narrow_capture_is "a stream cut inside a hit" "${work}/stream" 2 1 "/p/a"
: > "${work}/stream"
narrow_capture_is "an empty stream" "${work}/stream" 2 1 ""
narrow_capture_is "a capture that does not read" "${work}/no-such-stream" 2 1 ""

# decode_acl over crafted values: each value outside the form the kernel writes raises, ahead of any reader's filter,
# beside a valid control holding a named entry under a mask.
if [[ -x /usr/bin/python3 ]]; then
    decode_is() {  # decode_is <what> <want: ok|error> <python list of (tag, perm, id)>
        local got
        got="$(/usr/bin/python3 -I -c "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}"'
entries = '"$3"'
data = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
try:
    decode_acl(data)
    print("ok")
except ValueError as error:
    print("error: %s" % error)
' 2>&1)"
        if [[ "${got}" == "$2"* ]]; then pass "decode: $1 -> ${got}"; else fail "decode: $1 -> ${got}, want $2"; fi
    }
    undefined=0xFFFFFFFF
    base="(0x01, 6, ${undefined}), (0x04, 4, ${undefined}), (0x20, 0, ${undefined})"
    decode_is "control: a valid ACL with a named entry under a mask" ok "[${base}, (0x02, 6, 5001), (0x10, 4, ${undefined})]"
    decode_is "control: the base entries alone" ok "[${base}]"
    decode_is "a header alone" error "[]"
    decode_is "an entry set short of other::" error "[(0x01, 6, ${undefined}), (0x04, 4, ${undefined})]"
    decode_is "an unknown tag" error "[${base}, (0x40, 4, ${undefined})]"
    decode_is "a permission field outside rwx" error "[${base}, (0x02, 8, 5001), (0x10, 4, ${undefined})]"
    decode_is "a qualifier on a base entry" error "[(0x01, 6, 0), (0x04, 4, ${undefined}), (0x20, 0, ${undefined})]"
    decode_is "a named entry without a qualifier" error "[${base}, (0x02, 6, ${undefined}), (0x10, 4, ${undefined})]"
    decode_is "one identity twice" error "[${base}, (0x02, 6, 5001), (0x02, 4, 5001), (0x10, 4, ${undefined})]"
    decode_is "a base entry twice" error "[${base}, (0x20, 0, ${undefined})]"
    decode_is "a named entry without a mask" error "[${base}, (0x08, 6, 5001)]"
else
    skip "decode" "/usr/bin/python3 not installed"
fi

finish
