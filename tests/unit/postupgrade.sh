#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/postupgrade.sh
# Hermetic unit test for `ai-tools-admin system post-upgrade`: the reconciliation of the .rpmnew copies an upgrade
# leaves beside the %config(noreplace) files this stack owns.
#
# Worth pinning because the command edits an operator-owned control-plane file and because its three treatments are
# what lets an operator predict it. The assertions therefore ask, per file, which treatment it got: the settings JSON is
# MERGED (each shipped declaration the kept file lacks arrives, the permission rules the file was kept for survive,
# a dated .bak lands first, and every addition is named), operator.conf is REPORTED and byte-identical afterwards,
# and the sudoers grant is SHOWN and neither written nor dropped -- its fixture here is a grant of everything
# to everyone, the one a silent adoption would be worst for. A kept file the registry does not name is found by its
# directory and never printed, since one may hold a credential. A copy that holds something its file lacks survives
# the run, because it is the baseline an operator merges from, and is named with its removal for when the merge is done;
# a spent copy -- byte-identical, or differing in the values the host set alone -- is listed under one question
# with the copies it supersedes, which a run without a terminal answers Yes.
#
# Drives the DEPLOYED helper against fixtures in the testdir through AI_TOOLS_POSTUPGRADE_ROOT, the root-only path hook
# (like AI_TOOLS_ALLOWLIST): the live control plane is never read, written or listed. Every run is under setsid, so each
# prompt is answered by its own default -- which is both what an unattended host gets and what makes the run
# reproducible.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root
# The command reads a copy, and the file beside it, only while no group or other account can write it or its directory,
# so the fixtures are made under a umask that leaves those bits clear whatever the invoker's.
umask 022

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-admin"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SHIPPED_SETTINGS="${REPO_ROOT}/src/opt/ai-tools/agents/claude-code/settings.json"

section "ai-tools-admin system post-upgrade: .rpmnew reconciliation (unit)"

if [[ ! -x "${HELPER}" ]]; then
    skip "system post-upgrade" "not installed at ${HELPER}"; finish; exit
elif [[ ! -r "${SHIPPED_SETTINGS}" ]]; then
    skip "system post-upgrade" "needs the shipped settings.json from the checkout"; finish; exit
elif ! command -v jq >/dev/null 2>&1; then
    fail "jq is missing -- it is a package dependency of the agent package"; finish; exit
fi

mktestdir
ROOT="${TESTDIR}/root"
SETTINGS="${ROOT}/opt/ai-tools/.claude/settings.json"
CONF="${ROOT}/etc/ai-tools/operator.conf"
SUDOERS="${ROOT}/etc/sudoers.d/ai-tools"

# Each case starts from an empty prefix root, so no case inherits another's leftovers.
reset_root() {
    rm -rf "${ROOT}"
    mkdir -p "${ROOT}/opt/ai-tools/.claude" "${ROOT}/etc/ai-tools/endpoints" "${ROOT}/etc/sudoers.d" "${ROOT}/etc/codex"
}

# Run the deployed command against the fixture root and echo everything it said.
run_pu() {
    setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade < /dev/null 2>&1 || true
}
# run_pu_rc: the same run, its output in `out` and its exit status in `pu_rc`.
run_pu_rc() {
    pu_rc=0
    out="$(setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade < /dev/null 2>&1)" || pu_rc=$?
}

# ── `--check`: the findings as the record stream ai-tools-records(5) states ──────────────────
# It is what cron runs, so a clean host must print no output at all and exit 0, a finding must be one row of the stream
# -- read here by column name off the header, so a column appended later leaves the reader as it is -- and a merge
# the interactive run would make must be reported without being made. A finding that needs attention exits 4, a source
# the check could not read exits 5, and the findings that need no action appear under `--all` alone and leave the exit
# at 0. The column registry is read from the library the helper reads, the installed one first.
RECORDS_BASE_LIB="/usr/local/lib/ai-tools/records-base.lib.sh"
[[ -r "${RECORDS_BASE_LIB}" ]] || RECORDS_BASE_LIB="${REPO_ROOT}/src/usr/local/lib/ai-tools/records-base.lib.sh"
# shellcheck source=../../src/usr/local/lib/ai-tools/records-base.lib.sh
source "${RECORDS_BASE_LIB}"
run_check() {
    local rc=0
    out="$(setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade --check "$@" \
        < /dev/null 2>&1)" || rc=$?
    check_rc="${rc}"
}
# has_finding <code> <subject> <finding> <detail> [<item>]: the stream holds a row with those fields. The item is
# compared as written on the wire (two components joined by the literal `\t` the framing writes) and left unchecked
# when not given; the values are passed through the environment, since `awk -v` would read that `\t` as a tab.
# The fixture values are printable ASCII without a backslash, so a field on the wire is its value.
has_finding() {
    HF_CODE="$1" HF_SUBJECT="$2" HF_FINDING="$3" HF_DETAIL="$4" HF_ITEM="${5-}" HF_CHECK_ITEM="$#" awk -F '\t' '
        NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["code"] == ENVIRON["HF_CODE"] && $col["subject"] == ENVIRON["HF_SUBJECT"] \
            && $col["finding"] == ENVIRON["HF_FINDING"] && $col["detail"] == ENVIRON["HF_DETAIL"] \
            && (ENVIRON["HF_CHECK_ITEM"] < 5 || $col["item"] == ENVIRON["HF_ITEM"]) { found = 1 }
        END { exit !found }' <<< "${out}"
}
# pu_sourced <stubs> [arg...]: run the sourced helper's post-upgrade with <stubs> defined after the load, its output
# in `out` and its status in `check_rc`; a root helper sets its own PATH, so a stub is a shell function.
pu_sourced() {
    local stubs="$1"
    shift
    check_rc=0
    # shellcheck disable=SC2016  # the body is the inner shell's, expanded there
    out="$(setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" bash -c '
        helper="$1"; stubs="$2"; shift 2; mode=("$@"); set --
        source "${helper}"
        eval "${stubs}"
        system_dispatch post-upgrade "${mode[@]}"' _ "${HELPER}" "${stubs}" "$@" < /dev/null 2>&1)" || check_rc=$?
}
# row_detail <finding> <subject>: the detail of the first row carrying <finding> about <subject>.
row_detail() {
    RD_FINDING="$1" RD_SUBJECT="$2" awk -F '\t' 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["finding"] == ENVIRON["RD_FINDING"] && $col["subject"] == ENVIRON["RD_SUBJECT"] { print $col["detail"]; exit }' \
        <<< "${out}"
}
# has_row <finding> <subject>: the stream holds a row carrying <finding> about <subject>, whatever its detail, so a row
# with an empty detail is told from no row.
has_row() {
    HR_FINDING="$1" HR_SUBJECT="$2" awk -F '\t' 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["finding"] == ENVIRON["HR_FINDING"] && $col["subject"] == ENVIRON["HR_SUBJECT"] { found = 1 }
        END { exit !found }' <<< "${out}"
}
# count_rows <finding>: how many rows carry <finding>.
count_rows() { awk -F '\t' -v f="$1" 'NR > 1 && $6 == f { n++ } END { print n + 0 }' <<< "${out}"; }
# record_ids_unique: no two rows of the stream share a record id.
record_ids_unique() { [[ -z "$(tail -n +2 <<< "${out}" | cut -f4 | sort | uniq -d)" ]]; }

# stream_is_well_formed: the first line is the header the column registry declares, and every other line is one row
# in the shape a post-upgrade finding takes -- eleven fields, an empty occurred-at and operator, a 16-hex id, a severity
# and subject-type this report writes, and an absolute subject.
stream_is_well_formed() {
    local header rows
    header="$(printf '%s\t' "${AI_TOOLS_RECORDS_BASE__COLUMNS[@]%%:*}")"; header="${header%$'\t'}"
    rows="$(tail -n +2 <<< "${out}")"
    [[ "${out%%$'\n'*}" == "${header}" ]] \
        && ! grep -qvP '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\t\tMSG-[A-Z]\d[A-Z]\d\t[0-9a-f]{16}\t(attention|unreadable|info)\t[a-z-]+\t(file|directory|link)\t\t[^\t]*\t/[^\t]+\t[^\t]*$' \
            <<< "${rows}"
}

# The sidecars the run left beside a file, as a count -- a keyval file must gain none.
sidecars() {
    local file="$1" found=()
    shopt -s nullglob
    found=( "${file}".*.bak "${file}".*.shipped )
    shopt -u nullglob
    printf '%d' "${#found[@]}"
}

declares() {
    jq -e --arg e "$2" --arg c "$3" \
        '[.hooks[$e][]?.hooks[]?.command] | index($c) != null' "$1" >/dev/null 2>&1
}
# declares_not <file> <event>: <file> is JSON that does not declare a hook under <event>.
declares_not() { jq -e --arg e "$2" '(.hooks[$e] // []) | length == 0' "$1" >/dev/null 2>&1; }

# ── (A) Nothing waiting ───────────────────────────────────────────────────────────────────────
# Doubles as the probe for a deployed helper that predates the command: it dies on an unknown subcommand instead
# of reporting a reconciled host.
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
printf 'OPERATORS="root"\n' > "${CONF}"
before="$(md5sum "${SETTINGS}" "${CONF}")"
out="$(run_pu)"
if [[ "${out}" != *"Post-upgrade complete -- nothing left to do"* ]]; then
    skip "system post-upgrade" "deployed ai-tools-admin predates the command -- re-run sudo ./install.sh install"
    finish; exit
fi
if [[ "$(md5sum "${SETTINGS}" "${CONF}")" == "${before}" ]]; then
    pass "a host with no package or installer copy closes with nothing left to do, and nothing is touched"
else
    fail "a file with no copy beside it was modified"
fi

# ── (B) settings.json: the merge that carries a newly shipped hook onto a kept file ───────────
reset_root
jq 'del(.hooks.PreToolUse) | .permissions.deny += ["Bash(hosttuned:*)"]' \
    "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
cp "${SETTINGS}" "${TESTDIR}/pre-merge.json"
shipped_cmd="$(jq -r '.hooks.PreToolUse[0].hooks[0].command' "${SHIPPED_SETTINGS}")"
out="$(run_pu)"

if declares "${SETTINGS}" PreToolUse "${shipped_cmd}"; then
    pass "the declaration the kept file lacked arrives"
else
    fail "PreToolUse '${shipped_cmd}' is still undeclared after the merge"
fi
if jq -e '[.permissions.deny[]] | index("Bash(hosttuned:*)") != null' "${SETTINGS}" >/dev/null 2>&1 \
        && declares "${SETTINGS}" PostToolUse "$(jq -r '.hooks.PostToolUse[0].hooks[0].command' "${SHIPPED_SETTINGS}")"; then
    pass "the host's own deny entry and its existing hooks survive the merge"
else
    fail "the merge did not preserve the file it was kept for"
fi
if [[ "${out}" == *"+ PreToolUse: ${shipped_cmd}"* ]]; then
    pass "every addition is named, so the edit is reviewable in the run's output"
else
    fail "the run did not name the declaration it added"
fi

shopt -s nullglob
baks=( "${SETTINGS}".*.bak )
shopt -u nullglob
if [[ ${#baks[@]} -eq 1 ]] && cmp -s "${baks[0]}" "${TESTDIR}/pre-merge.json"; then
    pass "a dated .bak holds exactly what the operator had before the merge"
else
    fail "the pre-merge file was not backed up (found ${#baks[@]} .bak copies)"
fi
if [[ ${#baks[@]} -eq 1 && "${out}" == *"${baks[0]}"* ]]; then
    pass "the backup is named in the output, not just written"
else
    fail "the run did not name the backup it wrote"
fi
# Once the hook arrives, the host's own deny rule is all that differs from the copy. It is the host's, so it is listed
# as such and not counted, and the copy holds nothing the file lacks: it is spent, and the run without a terminal
# removes it.
if [[ ! -e "${SETTINGS}.rpmnew" && "${out}" == *"• removed ${SETTINGS}.rpmnew"* \
      && "${out}" == *"kept as yours"* && "${out}" == *"deny: Bash(hosttuned:*)"* ]]; then
    pass "the copy is spent once the hook is merged and is removed, the host's own rule listed as its"
else
    fail "kept a spent .rpmnew, or did not name the host's rule as its own: ${out}"
fi

# The command claims to be idempotent, and an operator re-runs it: a second pass over the same copy does not merge
# a declaration and does not write a second backup.
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
out="$(run_pu)"
shopt -s nullglob
baks_again=( "${SETTINGS}".*.bak )
shopt -u nullglob
if [[ "${out}" == *"already current"* && ${#baks_again[@]} -eq ${#baks[@]} ]]; then
    pass "a re-run merges nothing and writes no second backup"
else
    fail "the re-run was not a no-op (${#baks_again[@]} backups, expected ${#baks[@]})"
fi

# ── (C) settings.json: hooks already current ─────────────────────────────────────────────────
reset_root
jq '.permissions.deny += ["Bash(hosttuned:*)"]' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
before="$(md5sum < "${SETTINGS}")"
out="$(run_pu)"
if [[ "${out}" == *"already current"* && "$(md5sum < "${SETTINGS}")" == "${before}" \
        && "$(sidecars "${SETTINGS}")" == 0 && ! -e "${SETTINGS}.rpmnew" ]]; then
    pass "a file already declaring everything shipped is left byte-identical without a backup, and its spent copy is removed"
else
    fail "a current file was rewritten or backed up, or its spent copy kept: ${out}"
fi

# ── (C2) settings.json: the rules and settings left once the hooks are current, compared as sets ─────────────
# The shape an upgraded host shows: two deny rules the package added, one rule of the host's own, the ask list moved
# ahead of allow, and the two Bash PostToolUse commands split into two groups, as the hook merge leaves them.
# Only the two missing rules are the operator's to act on; order and grouping are not differences.
reset_root
jq '.permissions.deny -= ["Bash(gpg)", "Bash(gpg *)"] | .permissions.deny += ["Bash(hosttuned:*)"]
    | .permissions = ({ask: .permissions.ask} + .permissions)
    | .hooks.PostToolUse = [.hooks.PostToolUse[] | if .matcher == "Bash" then (.hooks[] as $h | .hooks = [$h]) else . end]' \
    "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
before="$(md5sum < "${SETTINGS}")"
out="$(run_pu)"
if [[ "${out}" == *"rules this version ships that the file does not carry"* && "${out}" == *"deny: Bash(gpg)"* \
      && "${out}" == *"deny: Bash(gpg *)"* && "${out}" == *"kept as yours"* && "${out}" == *"deny: Bash(hosttuned:*)"* \
      && "${out}" != *"other settings differ"* && "${out}" != *"@@"* \
      && "${out}" == *"sudoedit ${SETTINGS} ${SETTINGS}.rpmnew"* ]]; then
    pass "the missing rules are named, the host's own listed as its, and order and hook grouping are not shown"
else
    fail "the settings difference was not reported as sets: ${out}"
fi
if [[ "$(md5sum < "${SETTINGS}")" == "${before}" && -f "${SETTINGS}.rpmnew" ]]; then
    pass "the settings file is left as written"
else
    fail "the set comparison wrote the settings file or dropped its copy"
fi
run_check
if [[ "${check_rc}" == 4 ]] \
        && has_finding MSG-Z8U4 "${SETTINGS}" rule-missing 'deny: Bash(gpg)' 'deny\tBash(gpg)' \
        && has_finding MSG-Z8U4 "${SETTINGS}" rule-missing 'deny: Bash(gpg *)' 'deny\tBash(gpg *)' \
        && ! grep -qF 'hosttuned' <<< "${out}" && ! grep -qF 'rpmnew-differs' <<< "${out}"; then
    pass "--check reports each missing rule as rule-missing with the list and the rule as its item, and neither the host's rule nor the layout"
else
    fail "--check did not report the missing rules alone (exit ${check_rc}): ${out}"
fi

# A difference in order and layout alone is not one to carry over, and a changed setting outside the rule lists is shown
# as one.
jq '.permissions = ({ask: .permissions.ask} + .permissions)' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"apart from order and layout"* && "${out}" == *"nothing is left to carry over"* ]]; then
    pass "a file differing only in order is reported as having nothing to carry over"
else
    fail "an order-only difference was reported as one to act on: ${out}"
fi
jq '.env.CLAUDE_CODE_MAX_OUTPUT_TOKENS = 1' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"other settings differ"* && "${out}" == *"CLAUDE_CODE_MAX_OUTPUT_TOKENS"* \
      && "${out}" == *"--- ${SETTINGS}"* ]]; then
    pass "a setting outside the rule lists is shown as a diff labelled with the real files"
else
    fail "a changed setting was not shown: ${out}"
fi

# ── (C3) The reference is the newest copy beside the file, whichever route left it ─────────────
# A host whose install routes alternated holds both a package copy and an installer copy. The one compared is the newest
# by modification time: an older .rpmnew beside a newer .shipped reads the installer's, the reverse reads the package's,
# and each block names which. A .shipped alone -- a from-source host, where no rpm parks a copy -- drives the settings
# treatment and the `--check` findings as a .rpmnew does. The reference in use is not repeated under the earlier-copies
# list.
reset_root
jq '.permissions.deny -= ["Bash(gpg)", "Bash(gpg *)"]' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
INSTALLER_COPY="${SETTINGS}.20250101-1.shipped"
cp "${SHIPPED_SETTINGS}" "${INSTALLER_COPY}"; touch -d 2025-01-01 "${INSTALLER_COPY}"
printf '{"permissions":{"deny":["Bash(old:*)"]}}\n' > "${SETTINGS}.rpmnew"; touch -d 2019-01-01 "${SETTINGS}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"installer copy: ${INSTALLER_COPY}"* && "${out}" == *"deny: Bash(gpg)"* \
      && "${out}" != *"deny: Bash(old:*)"* && "${out}" != *"package copy: ${SETTINGS}.rpmnew"* ]]; then
    pass "a .shipped newer than the .rpmnew is the copy compared, and the block names it as the installer's"
else
    fail "the newer installer copy was not the reference: ${out}"
fi
if ! grep -qF "  ${INSTALLER_COPY}" <<< "${out}"; then
    pass "the installer copy in use is not listed again among the earlier copies"
else
    fail "the reference copy was listed as an earlier copy too: ${out}"
fi
touch -d 2026-01-01 "${SETTINGS}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"package copy: ${SETTINGS}.rpmnew"* && "${out}" == *"deny: Bash(old:*)"* \
      && "${out}" != *"installer copy:"* && "${out}" == *"  ${INSTALLER_COPY}"* ]]; then
    pass "a .rpmnew newer than the .shipped is the copy compared, and the older .shipped is listed as an earlier copy"
else
    fail "the newer package copy was not the reference: ${out}"
fi
rm -f "${SETTINGS}.rpmnew"
run_check
if [[ "${check_rc}" == 4 ]] \
        && has_finding MSG-Z8U4 "${SETTINGS}" rule-missing 'deny: Bash(gpg)' 'deny\tBash(gpg)'; then
    pass "a .shipped alone, the from-source host's copy, drives --check's rule-missing findings"
else
    fail "--check did not read the installer copy as the reference (exit ${check_rc}): ${out}"
fi

# ── (C4) A file dated after the clock stops the comparison and names the clock first ──────────
# The copy compared is the newest by date, so under a clock that is behind -- a host with no battery-backed clock,
# booted offline -- the comparison picks the wrong copy. A copy dated after now is therefore reported as the clock being
# behind: the interactive run names it and the file to set, does not compare a file, and needs attention; `--check`
# writes an `error` row, a reading that could not be made, and exits 5.
reset_root
jq '.permissions.deny -= ["Bash(gpg)"]' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"; touch -d '+2 days' "${SETTINGS}.rpmnew"
run_pu_rc
assert_msg MSG-S5S2 "${out}" "a copy dated after the system clock is reported as the clock being behind"
if [[ "${pu_rc}" == 5 && "${out}" == *"Post-upgrade assessment incomplete"* ]]; then
    pass "the interactive run under a clock that is behind exits 5, an assessment that did not complete"
else
    fail "the interactive run under a clock that is behind exited ${pu_rc}: ${out}"
fi
if [[ "${out}" == *"${SETTINGS}.rpmnew"* && "${out}" == *"set the clock first"* \
      && "${out}" != *"rules this version ships"* && "${out}" != *"package copy: ${SETTINGS}.rpmnew"* ]]; then
    pass "the report names the future-dated copy and the clock, and compares no file"
else
    fail "a comparison ran under a clock that is behind: ${out}"
fi
run_check
if [[ "${check_rc}" == 5 ]] && has_finding MSG-Y3J5 "${SETTINGS}.rpmnew" error \
        "dated $(date -d "@$(stat -c %Y "${SETTINGS}.rpmnew")" '+%Y-%m-%d %H:%M:%S'), after the system clock -- set the clock before acting on this report" clock \
        && ! grep -qF 'rule-missing' <<< "${out}"; then
    pass "--check writes an error row for the future-dated copy, no rule finding, and exits 5"
else
    fail "--check under a clock that is behind (exit ${check_rc}): ${out}"
fi

# ── (D) A merge that matches the shipped copy spends it ──────────────────────────────────────
reset_root
jq . "${SHIPPED_SETTINGS}" > "${SETTINGS}.rpmnew"
cp "${SETTINGS}.rpmnew" "${TESTDIR}/canonical.json"
jq '.hooks.PostToolUse = [ .hooks.PostToolUse[0] ]' "${TESTDIR}/canonical.json" > "${SETTINGS}"
out="$(run_pu)"
if [[ ! -e "${SETTINGS}.rpmnew" ]] && cmp -s "${SETTINGS}" "${TESTDIR}/canonical.json" \
        && [[ "${out}" == *"nothing is left to carry over"* && "${out}" == *"• removed ${SETTINGS}.rpmnew"* ]]; then
    pass "a copy the merge leaves nothing to carry over from is removed, and the removal is named"
else
    fail "kept a spent .rpmnew, or did not say the merge left nothing to carry over: ${out}"
fi

# ── (E) operator.conf: reported, never written ───────────────────────────────────────────────
reset_root
cat > "${CONF}" <<'CONF'
# The host's own file, as an upgrade found it.
OPERATORS="root"
#EXISTING_OPTION="a"
CONF
cat > "${CONF}.rpmnew" <<'CONF'
# The template this version ships.
#OPERATORS=""
#EXISTING_OPTION="a"

# The option this version introduces.
#NEW_OPTION="b"
CONF
cp "${CONF}" "${TESTDIR}/pre.conf"
out="$(run_pu)"

if grep -qE '^  operator\.conf: +NEW_OPTION$' <<< "${out}"; then
    pass "an option the kept file never mentions is named"
else
    fail "the new option was not reported"
fi
if ! grep -qE '^  operator\.conf: +EXISTING_OPTION$' <<< "${out}"; then
    pass "an option the operator has already commented out is not re-announced"
else
    fail "re-announced an option the file already mentions"
fi
if cmp -s "${CONF}" "${TESTDIR}/pre.conf" && [[ "$(sidecars "${CONF}")" == 0 ]]; then
    pass "the file is byte-identical afterwards and gains no sidecar"
else
    fail "a KEY=value config was rewritten or backed up"
fi
if [[ -f "${CONF}.rpmnew" && "${out}" == *"carry over what you want by hand, then remove:"* \
      && "${out}" == *"sudo rm -f -- ${CONF}.rpmnew"* ]]; then
    pass "the copy to merge from is kept, with the hand-merge named"
else
    fail "dropped the .rpmnew an operator still has to merge by hand"
fi

# ── (E2) operator.conf: the removal is offered only when the file covers every option and the prose ─────
# Every option mentioned and the same comment prose, only re-wrapped: the copy is kept, since a re-wrapped comment
# is not the evidence an automatic removal takes, and its removal is printed for the operator; `--check` does not write
# a row.
reset_root
printf '# The accounts enrolled as operators, managed by\n# the admin command.\nOPERATORS="root"\n' > "${CONF}"
printf '# The accounts enrolled as operators,\n# managed by the admin command.\n#OPERATORS=""\n' > "${CONF}.rpmnew"
run_pu_rc
if [[ -f "${CONF}.rpmnew" && "${out}" == *"sudo rm -f -- ${CONF}.rpmnew"* && "${out}" != *"comments differ"* \
      && "${out}" != *"Spent and superseded"* ]]; then
    pass "a copy whose comments are only re-wrapped is kept, with its removal printed and not asked"
else
    fail "a re-wrapped copy was removed, or its removal not printed: ${out}"
fi
run_check
if [[ "${check_rc}" == 0 && -z "${out}" ]]; then
    pass "--check does not write a row for a formatting-only difference"
else
    fail "--check over a re-wrapped copy (exit ${check_rc}): ${out}"
fi
run_pu_rc
if [[ "${out}" == *"kept as set: OPERATORS"* ]]; then
    pass "the host's own settings are named as kept"
else
    fail "the host's own settings were not named"
fi
if [[ "${pu_rc}" == 4 && "${out}" == *"Post-upgrade complete -- 1 copy to remove"* ]]; then
    pass "a run that left a copy to remove closes by naming it, and exits 4"
else
    fail "a run that left a copy to remove closed with exit ${pu_rc}: ${out}"
fi
# The same file with one comment reworded: the copy now holds prose the file lacks, so no removal is offered.
printf '# The accounts that run agent sessions,\n# managed by the admin command.\n#OPERATORS=""\n' > "${CONF}.rpmnew"
run_pu_rc
if [[ "${out}" == *"comments differ"* && "${out}" == *"carry over what you want by hand, then remove:"* \
      && -f "${CONF}.rpmnew" ]]; then
    pass "a reworded comment keeps the copy and names the difference to carry over"
else
    fail "a copy carrying new prose was not kept for a merge: ${out}"
fi
if [[ "${pu_rc}" == 4 && "${out}" == *"Post-upgrade complete -- 1 file to merge by hand"* \
      && "${out}" != *"Happy merging"* && "${out}" != *"good to go"* ]]; then
    pass "a run that left a file to merge closes by naming it, and exits 4"
else
    fail "a run that left a file to merge closed with exit ${pu_rc}: ${out}"
fi
if grep -qxE '  SUDO_EDITOR=(meld|vimdiff) sudoedit <file> <copy>' <<< "${out}"; then
    pass "a run with a difference left to act on prints the sudoedit comparison, the file on the left, on a line of its own"
else
    fail "the meld line is missing where a difference is left: ${out}"
fi

# A host kept from before the bracketed list form: each commented default is a setting, not prose, so a template
# that writes the same defaults in brackets is still a copy adding nothing, and its removal is offered.
printf '# Walk skips.\n#SKIP_VCS_DIRS=".git"\n#SKIP_PACKAGE_DIRS="node_modules .venv packages"\nOPERATORS="root"\n' \
    > "${CONF}"
printf '# Walk skips.\n#SKIP_VCS_DIRS=[.git]\n#SKIP_PACKAGE_DIRS=[node_modules, .venv, packages]\n#OPERATORS=[]\n' \
    > "${CONF}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"sudo rm -f -- ${CONF}.rpmnew"* && "${out}" != *"comments differ"* ]]; then
    pass "commented defaults moved to the bracketed form are not reported as changed prose"
else
    fail "a template differing only in the list form of its commented defaults was reported: ${out}"
fi

# ── (E2b) operator.conf: the merge opens the copy with the host's values carried in ────────────────────────
# The host's settings differ from the template by design, so a merge against the raw copy shows each of them
# as a difference the operator has to review and leave. The right-hand pane is therefore <file>.rpmnew-merge, the copy
# with every value the file sets carried in -- a set key and a commented default alike -- so what differs is
# what the version changed. It is written root-only, since a kept KEY=value file may hold a credential,
# and does not outlive the .rpmnew it is made from.
reset_root
printf '# Host options.\nOPERATORS="alice"\nAI_TOOLS_AGENTS=[agent-acme]\n' > "${CONF}"
printf '# Host options.\nOPERATORS=[]\n#AI_TOOLS_AGENTS=[]\n\n# The option this version introduces.\n#NEW_OPTION="b"\n' \
    > "${CONF}.rpmnew"
cp "${CONF}" "${TESTDIR}/pre.conf"
cp "${CONF}.rpmnew" "${TESTDIR}/pre.rpmnew"
out="$(run_pu)"
merge_copy="${CONF}.rpmnew-merge"
if [[ "${out}" == *"sudoedit ${CONF} ${merge_copy}"* \
      && "${out}" == *"sudo rm -f -- ${CONF}.rpmnew"* ]]; then
    pass "the merge opens the file beside the copy carrying the host's values, and names the copy's removal"
else
    fail "the merge does not open the merge copy, or does not name it for removal: ${out}"
fi
merge_diff="$(diff "${CONF}" "${merge_copy}" 2>&1 || true)"
if [[ -f "${merge_copy}" ]] && grep -qx 'OPERATORS="alice"' "${merge_copy}" \
      && grep -qx 'AI_TOOLS_AGENTS=\[agent-acme\]' "${merge_copy}" \
      && grep -q '^> #NEW_OPTION=' <<< "${merge_diff}" && ! grep -q '^<' <<< "${merge_diff}"; then
    pass "the merge copy carries a set key and a commented default, so only the version's own changes differ"
else
    fail "the merge copy still differs in the host's values: ${merge_diff}"
fi
if [[ "$(stat -c '%u %a' "${merge_copy}" 2>/dev/null)" == "0 600" ]]; then
    pass "the merge copy is 0600 root"
else
    fail "the merge copy is readable beyond root: $(stat -c '%U %a' "${merge_copy}" 2>&1)"
fi
if cmp -s "${CONF}" "${TESTDIR}/pre.conf" && cmp -s "${CONF}.rpmnew" "${TESTDIR}/pre.rpmnew"; then
    pass "neither the file nor the package copy is written"
else
    fail "the file or its .rpmnew changed"
fi
# A copy that differs only in the values the host sets does not add an option or prose, so it is spent and removed,
# no merge is offered, and the merge copy the previous run wrote is removed rather than left with the host's values
# in it.
printf '# Host options.\nOPERATORS=[]\n#AI_TOOLS_AGENTS=[]\n' > "${CONF}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"only in the values set here"* && "${out}" != *"sudoedit ${CONF} "* \
      && "${out}" == *"• removed ${CONF}.rpmnew"* && ! -e "${CONF}.rpmnew" && ! -e "${merge_copy}" ]]; then
    pass "a copy differing only in the host's values is removed, with no merge offered and no merge copy left"
else
    fail "a copy differing only in the host's values was offered as a merge, or a merge copy was left: ${out}"
fi
# Once the operator removes the .rpmnew, the next run removes the merge copy made from it, and names it.
printf 'OPERATORS="alice"\n' > "${merge_copy}"
rm -f "${CONF}.rpmnew"
out="$(run_pu)"
if [[ ! -e "${merge_copy}" && "${out}" == *"removed ${merge_copy}"* ]]; then
    pass "a merge copy whose package copy is gone is removed and named"
else
    fail "a merge copy outlived its package copy: ${out}"
fi

# The merge copy keeps the copy's own line and takes the file's value in place of the copy's, so the text outside
# the value -- an inline comment, the spacing around `=` -- is a difference the copy is kept for, with its merge,
# and a difference in the value alone, quoted or commented out in the copy, spends it. value_case <file-text>
# <copy-text>: x.conf and its .rpmnew holding those lines, run, the status in pu_rc.
VALUE_FILE="${ROOT}/etc/ai-tools/x.conf"
value_case() {
    reset_root
    printf '%s\n' "$1" > "${VALUE_FILE}"; printf '%s\n' "$2" > "${VALUE_FILE}.rpmnew"
    run_pu_rc
}
kept_labels=("an inline comment the copy adds" "the copy's spacing around =" "a comment on a line of its own"
    "an inline comment the file's line carries")
kept_files=('A=1' 'A=1' 'A=1' 'A=1 # set here')
kept_copies=('A=1 # new documentation' 'A = 1' $'# new documentation\nA=1' 'A=1')
for index in "${!kept_labels[@]}"; do
    value_case "${kept_files[index]}" "${kept_copies[index]}"
    if [[ "${pu_rc}" == 4 && -f "${VALUE_FILE}.rpmnew" && "${out}" == *"sudoedit ${VALUE_FILE} ${VALUE_FILE}.rpmnew-merge"* ]]; then
        pass "${kept_labels[index]} keeps the copy at exit 4 with its merge command"
    else
        fail "${kept_labels[index]} (exit ${pu_rc}): ${out}"
    fi
done
if [[ "$(cat "${VALUE_FILE}.rpmnew-merge" 2>/dev/null)" == 'A=1' ]]; then
    pass "the merge copy keeps the copy's line without the file's inline comment"
else
    fail "the merge copy over a file's inline comment: $(cat "${VALUE_FILE}.rpmnew-merge" 2>&1)"
fi
spent_labels=("a value alone" "a quoted value holding a #" "a commented default the file sets"
    "a file's quoted value over a bare one")
spent_files=('A=1' 'A="host # value"' 'A=2' 'A="2"')
spent_copies=('A=2' 'A="shipped # value"' '#A=1' 'A=1')
for index in "${!spent_labels[@]}"; do
    value_case "${spent_files[index]}" "${spent_copies[index]}"
    if [[ "${pu_rc}" == 0 && ! -e "${VALUE_FILE}.rpmnew" && "${out}" == *"only in the values set here"* ]]; then
        pass "a copy differing in ${spent_labels[index]} is spent and removed at exit 0"
    else
        fail "a copy differing in ${spent_labels[index]} (exit ${pu_rc}): ${out}"
    fi
done

# A from-source host compares against a dated .shipped, which stays as recovery material, so its merge copy is
# <copy>-merge too and lives only while a merge is pending: once the file carries what the copy added, the next run
# removes it and names it. A same-named file another account owns is not this command's to remove.
reset_root
printf '# Host options.\nOPERATORS="alice"' > "${CONF}"
printf '# Host options.\n#OPERATORS=[]\n' > "${CONF}.20200101.shipped"
out="$(run_pu)"
if [[ "${out}" == *"only in the values set here"* && "${out}" != *"sudoedit ${CONF} "* ]]; then
    pass "a file without a final newline that differs from its copy only in its values is not offered a merge"
else
    fail "a missing final newline was offered as a merge: ${out}"
fi
printf '# Host options.\n#OPERATORS=[]\n\n# The option this version introduces.\n#NEW_OPTION="b"\n' \
    > "${CONF}.20200102.shipped"
touch -d '2020-01-02' "${CONF}.20200102.shipped"; touch -d '2020-01-01' "${CONF}.20200101.shipped"
out="$(run_pu)"
shipped_merge="${CONF}.20200102.shipped-merge"
if [[ "${out}" == *"sudoedit ${CONF} ${shipped_merge}"* && "$(stat -c '%u %a' "${shipped_merge}" 2>/dev/null)" == "0 600" ]]
then
    pass "a .shipped copy's merge opens a 0600 root merge copy beside it"
else
    fail "a .shipped copy did not get its merge copy: ${out}"
fi
printf '# Host options.\nOPERATORS="alice"\n\n# The option this version introduces.\n#NEW_OPTION="b"\n' > "${CONF}"
out="$(run_pu)"
if [[ ! -e "${shipped_merge}" && "${out}" == *"removed ${shipped_merge}"* && ! -e "${CONF}.20200102.shipped" \
      && "${out}" == *"• removed ${CONF}.20200102.shipped"* ]]; then
    pass "once the merge is done the merge copy is removed and named, and the .shipped, differing in host-set values alone, is spent and removed"
else
    fail "a merge copy outlived its pending merge, or the spent .shipped copy was kept: ${out}"
fi
printf 'OPERATORS="planted"\n' > "${CONF}.rpmnew-merge"
chown 65534 "${CONF}.rpmnew-merge"
out="$(run_pu)"
if [[ -f "${CONF}.rpmnew-merge" && "${out}" != *"removed ${CONF}.rpmnew-merge"* ]]; then
    pass "a merge copy another account owns is left as it is"
else
    fail "removed a merge copy root did not write: ${out}"
fi

# One rendering of the merge copy decides what the block names and whether the copy is spent, and the copy is placed
# at its exact name. A directory another account made at <copy>-merge in a sticky directory others write does not take
# a file: the block names the failed placement and opens the copy as shipped, and the copy is kept.
reset_root
chmod 1777 "${ROOT}/etc/ai-tools"
printf 'A=1\n' > "${CONF}"; printf 'A=1\n#B=2\n' > "${CONF}.rpmnew"
mkdir "${CONF}.rpmnew-merge"; chown 65534 "${CONF}.rpmnew-merge"
run_pu_rc
shopt -s nullglob dotglob; inside=("${CONF}.rpmnew-merge"/*); temporaries=("${ROOT}/etc/ai-tools/.ai-tools-merge."*)
shopt -u nullglob dotglob
if [[ "${pu_rc}" == 4 && -f "${CONF}.rpmnew" && -d "${CONF}.rpmnew-merge" && ${#inside[@]} == 0 && ${#temporaries[@]} == 0 \
      && "${out}" == *"sudoedit ${CONF} ${CONF}.rpmnew"$'\n'* && "${out}" != *"sudoedit ${CONF} ${CONF}.rpmnew-merge"* \
      && "${out}" == *"carry over what you want by hand, then remove:"* ]]; then
    assert_msg MSG-D3N7 "${out}" "the merge copy that could not be placed is named"
    pass "a directory at the merge copy's name takes no file, the merge opens the copy as shipped, and the copy is kept"
else
    fail "a directory at the merge copy's name (exit ${pu_rc}, ${#inside[@]} inside, ${#temporaries[@]} left): ${out}"
fi
# A 240-byte name: the copy and its merge copy fit the name limit, and a temporary file named for the copy would not.
# Host-set values alone differing, the copy is spent with no merge offered; a new key in the copy keeps it, with its
# merge copy placed and named.
reset_root
LONG_CONF="${ROOT}/etc/ai-tools/$(printf 'n%.0s' {1..235}).conf"
printf 'A=a\n' > "${LONG_CONF}"; printf 'A=b\n' > "${LONG_CONF}.rpmnew"
run_pu_rc
if [[ "${pu_rc}" == 0 && "${out}" == *"only in the values set here"* && "${out}" != *"sudoedit"* \
      && "${out}" == *"• removed ${LONG_CONF}.rpmnew"* && ! -e "${LONG_CONF}.rpmnew" ]]; then
    pass "a 240-byte name whose copy differs in host-set values alone is spent and removed at exit 0, with no merge offered"
else
    fail "a 240-byte name differing in host-set values alone (exit ${pu_rc}): ${out}"
fi
printf 'A=b\n#B=2\n' > "${LONG_CONF}.rpmnew"
run_pu_rc
if [[ "${pu_rc}" == 4 && -f "${LONG_CONF}.rpmnew" && -f "${LONG_CONF}.rpmnew-merge" \
      && "${out}" == *"sudoedit ${LONG_CONF} ${LONG_CONF}.rpmnew-merge"* ]]; then
    pass "the same name with a new key in its copy is kept, its merge copy placed and opened by the merge command"
else
    fail "a 240-byte name with a new key (exit ${pu_rc}): ${out}"
fi
# A rendering that _ai_tools_admin__render_merge_copy does not complete is a comparison that did not complete: the copy
# is kept at exit 5.
reset_root
printf 'A=1\n' > "${CONF}"; printf 'A=1\n#B=2\n' > "${CONF}.rpmnew"
pu_sourced '_ai_tools_admin__render_merge_copy() { return 1; }'
if [[ "${check_rc}" == 5 && -f "${CONF}.rpmnew" && "${out}" != *"Spent and superseded"* ]]; then
    assert_msg MSG-H8Q9 "${out}" "the rendering that could not be made is named"
    pass "a merge copy that cannot be rendered keeps the copy at exit 5"
else
    fail "a merge copy that cannot be rendered (exit ${check_rc}): ${out}"
fi

# A merge is pending and its merge copy could not be placed, so the merge opens the copy as shipped, and the merge copy
# an earlier run placed is removed. The prune's line gives a reason that holds there as well: this run does not use it.
reset_root
printf 'A=1\n' > "${CONF}"; printf 'A=1\n#B=2\n' > "${CONF}.rpmnew"
run_pu_rc
if [[ ! -f "${CONF}.rpmnew-merge" ]]; then
    fail "setup: the first run placed no merge copy at ${CONF}.rpmnew-merge (exit ${pu_rc}): ${out}"
else
    pu_sourced 'mktemp() { [[ "$1" != */.ai-tools-merge.* ]] || return 1; command mktemp "$@"; }'
    if [[ ! -e "${CONF}.rpmnew-merge" && -f "${CONF}.rpmnew" && "${out}" == *"sudoedit ${CONF} ${CONF}.rpmnew"$'\n'* \
          && "${out}" == *"• removed ${CONF}.rpmnew-merge -- this run did not use the previous merge copy"* ]]; then
        assert_msg MSG-D3N7 "${out}" "that run names the merge copy it could not place"
        pass "beside a pending merge, the earlier merge copy is removed for a reason that holds"
    else
        fail "the earlier merge copy beside a failed placement (exit ${check_rc}): ${out}"
    fi
fi

# ── (E3) A kept file another package ships: found, reported, and never printed ─────────────────────
# The registry is base's, so an integration's endpoint file is found by the directory it sits in. It carries a key,
# so neither its value nor the copy's content may reach the output.
reset_root
ENDPOINT="${ROOT}/etc/ai-tools/endpoints/example.conf"
printf 'EXAMPLE_API_KEY="apikey_secretvalue"\n' > "${ENDPOINT}"
printf '# Example endpoint.\n#EXAMPLE_API_KEY=""\n#EXAMPLE_TIMEOUT_MS="15000"\n' > "${ENDPOINT}.rpmnew"
printf 'approval_policy = "never"\n' > "${ROOT}/etc/codex/managed_config.toml"
printf 'approval_policy = "never"\ncheck_for_update_on_startup = false\n' > "${ROOT}/etc/codex/managed_config.toml.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"${ENDPOINT}"* && "${out}" == *"EXAMPLE_TIMEOUT_MS"* ]]; then
    pass "a .rpmnew the registry does not name is found and its new option named"
else
    fail "an integration's kept config was not reported: ${out}"
fi
if [[ "${out}" != *"secretvalue"* && "${out}" != *"check_for_update_on_startup"* ]]; then
    pass "neither a value nor a copy's content is printed for a discovered file"
else
    fail "a discovered file's content reached the output"
fi
if [[ "${out}" == *"sudoedit ${ROOT}/etc/codex/managed_config.toml ${ROOT}/etc/codex/managed_config.toml.rpmnew"* \
      && -f "${ROOT}/etc/codex/managed_config.toml.rpmnew" ]]; then
    pass "a file with no treatment is named with the sudoedit merge, the file on the left, and its copy kept"
else
    fail "a file with no treatment was not named, or its copy was dropped"
fi

# ── (E4) Provenance: a copy dated before this installation is said to be an earlier template ──────────
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"
printf '#OPERATORS=""\n' > "${CONF}.rpmnew"
touch -d 2020-01-01 "${CONF}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"dated 2020-01-01 -- older than this installation"* ]]; then
    pass "a copy older than the installation is named as an earlier version's template"
else
    fail "a stale copy was not dated or not marked as older: ${out}"
fi

# ── (E5) Earlier copies: a .bak is listed and kept, a .shipped goes with the spent copy that supersedes it ──────
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
printf '{}\n' > "${SETTINGS}.20200101.bak"
printf 'OPERATORS="root"\n' > "${CONF}"
printf 'OPERATORS=""\n' > "${CONF}.20200101-2.shipped"; touch -d 2020-01-01 "${CONF}.20200101-2.shipped"
# A package copy identical to the file is the newest, and spent, so the older .shipped it supersedes is removed with it.
cp "${CONF}" "${CONF}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"${SETTINGS}.20200101.bak  (before this installation)"* && -f "${SETTINGS}.20200101.bak" ]]; then
    pass "an earlier .bak is listed with its age and left in place"
else
    fail "an earlier .bak was not listed, or was removed: ${out}"
fi
if [[ "${out}" == *"superseded  ${CONF}.20200101-2.shipped"* && ! -e "${CONF}.20200101-2.shipped" \
      && ! -e "${CONF}.rpmnew" ]]; then
    pass "a .shipped older than a spent newest copy is listed as superseded and removed with it"
else
    fail "a superseded .shipped was not removed with its spent copy: ${out}"
fi
# Beside a newest copy that is not spent, the older .shipped stays, listed among the earlier copies.
printf 'OPERATORS=""\n' > "${CONF}.20200101-2.shipped"; touch -d 2020-01-01 "${CONF}.20200101-2.shipped"
printf '#OPERATORS=""\n# The option this version introduces.\n#NEW_OPTION="b"\n' > "${CONF}.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"  ${CONF}.20200101-2.shipped  (before this installation)"* && -f "${CONF}.20200101-2.shipped" ]]; then
    pass "beside a newest copy that is not spent, an older .shipped stays listed"
else
    fail "an older .shipped beside a kept copy was not listed, or was removed: ${out}"
fi

# ── (E6) A copy identical to the file gets no block, is listed under the question, and no comparison is offered ──
reset_root
mkdir -p "${ROOT}/etc/ai-tools/prompts"
PROMPT="${ROOT}/etc/ai-tools/prompts/prompt.md"
: > "${PROMPT}"; : > "${PROMPT}.rpmnew"
run_pu_rc
if ! grep -qxF "${PROMPT}" <<< "${out}" && grep -qxF "    spent       ${PROMPT}.rpmnew" <<< "${out}" \
      && [[ "${out}" != *"identical to the package copy"* && "${out}" == *"• removed ${PROMPT}.rpmnew"* \
      && "${out}" == *"Post-upgrade complete -- nothing left to do"* && "${pu_rc}" == 0 && ! -e "${PROMPT}.rpmnew" ]]; then
    pass "an identical copy gets no block, is listed under the question and removed, and the run has nothing left"
else
    fail "an identical copy was reported as a difference or not removed (exit ${pu_rc}): ${out}"
fi
if [[ "${out}" != *"sudoedit <file>"* ]]; then
    pass "a run with nothing left to merge does not offer a comparison"
else
    fail "the meld comparison was offered with nothing to merge: ${out}"
fi

# ── (E7) Earlier copies are listed in the order they were made ───────────────────────────────────
# An unnumbered copy is the name an earlier release gave the day's first, so it lists before that day's -2 and -3.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"
for suffix in 20200105-3 20200105 20200103 20200105-2; do : > "${CONF}.${suffix}.shipped"; done
# The reference is a package copy newer than every .shipped that the file does not match, so it is kept and every
# .shipped is an earlier copy, listed on a line of its own.
printf '#OPERATORS=""\n#NEW_OPTION="b"\n' > "${CONF}.rpmnew"; touch -d '-1 minute' "${CONF}".*.shipped
listed="$(run_pu | grep -E '^  /' | grep -oE 'operator\.conf\.[0-9-]+\.shipped' | tr '\n' ' ')"
if [[ "${listed}" == "operator.conf.20200103.shipped operator.conf.20200105.shipped operator.conf.20200105-2.shipped operator.conf.20200105-3.shipped " ]]; then
    pass "a day's copies list in the order they were made, the unnumbered first"
else
    fail "copies listed out of order: ${listed}"
fi

# ── (E8) An ask entry the kept file lacks: reported with or without a copy, and never written ────────
# rpm parks a copy only on the upgrade that changed the shipped file, so the run checks the kept settings.json
# with no .rpmnew waiting. The command is a stub under the prefix root, the only thing the check reads it for.
reset_root
mkdir -p "${ROOT}/usr/local/lib/ai-tools/typesafe"
: > "${ROOT}/usr/local/lib/ai-tools/typesafe/decide.mjs"
jq 'del(.permissions.ask)' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SETTINGS}" "${TESTDIR}/pre.settings"
out="$(run_pu)"
if [[ "${out}" == *'"Bash(node /usr/local/lib/ai-tools/typesafe/decide.mjs *)"'* \
      && "${out}" == *'right after its {:'* && "${out}" == *'"ask": ['* && "${out}" == *"Post-upgrade complete -- 1 warning"* ]]; then
    pass "a missing ask entry is named with the JSON to paste and where, and the run closes on one warning"
else
    fail "a missing ask entry was not reported: ${out}"
fi
if cmp -s "${SETTINGS}" "${TESTDIR}/pre.settings" && [[ "$(sidecars "${SETTINGS}")" == 0 ]]; then
    pass "the file is left byte-identical and gains no sidecar"
else
    fail "the ask check wrote to settings.json"
fi
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
out="$(run_pu)"
if [[ "${out}" != *"without asking"* && "${out}" == *"nothing left to do"* ]]; then
    pass "a file carrying every ask entry is not reported"
else
    fail "a current file was reported as missing an ask entry: ${out}"
fi

# ── (E8b) A key a managed file lacks against its shipped copy: named with the merge command, left as written ─────
# An agent's managed files are the ones its manifest declares, with the shipped copy under /usr/share/ai-tools; both,
# and the manifest, are read under the prefix root. A fixture agent declares one file whose shipped copy carries a key
# the kept file does not set, as a release adds one to a %config(noreplace) file.
reset_root
mkdir -p "${ROOT}/usr/local/lib/ai-tools/agents.d" "${ROOT}/usr/share/ai-tools/acme" "${ROOT}/etc/acme"
chmod 0755 "${ROOT}/usr/local/lib/ai-tools/agents.d"
printf 'npm_package=@acme/agent\nlauncher=acme\ndefault_enable=no\nmanaged_files=/etc/acme/req.toml\n' \
    > "${ROOT}/usr/local/lib/ai-tools/agents.d/acme.conf"
chmod 0644 "${ROOT}/usr/local/lib/ai-tools/agents.d/acme.conf"
printf 'pin = 1\n\n# why the feature is off\n[features]\nauto_start = false\n' > "${ROOT}/usr/share/ai-tools/acme/req.toml"
printf 'pin = 2\n' > "${ROOT}/etc/acme/req.toml"
cp "${ROOT}/etc/acme/req.toml" "${TESTDIR}/pre.req"
out="$(run_pu)"
if [[ "${out}" == *"req.toml -- keys this release ships that the file does not set"* \
      && "${out}" == *"features.auto_start"* \
      && "${out}" == *"sudo cp -- ${ROOT}/usr/share/ai-tools/acme/req.toml ${ROOT}/etc/acme/req.toml.rpmnew"* \
      && "${out}" == *"sudoedit ${ROOT}/etc/acme/req.toml ${ROOT}/etc/acme/req.toml.rpmnew"* \
      && "${out}" == *"1 file to merge by hand"* ]]; then
    pass "a key the kept file lacks is named, with the package copy recreated and merged, the file on the left"
else
    fail "a missing managed-file key was not reported: ${out}"
fi
if cmp -s "${ROOT}/etc/acme/req.toml" "${TESTDIR}/pre.req" && [[ "$(sidecars "${ROOT}/etc/acme/req.toml")" == 0 ]]; then
    pass "the managed file is left byte-identical and gains no sidecar"
else
    fail "the key check wrote to the managed file"
fi
run_check
if [[ "${check_rc}" == 4 ]] \
        && has_finding MSG-K5H2 "${ROOT}/etc/acme/req.toml" key-missing features.auto_start features.auto_start \
        && ! has_finding MSG-K5H2 "${ROOT}/etc/acme/req.toml" key-missing pin; then
    pass "--check reports the missing key as key-missing under its code, not the key set to another value, and exits 4"
else
    fail "--check did not report the missing key alone (exit ${check_rc}): ${out}"
fi
cp "${ROOT}/usr/share/ai-tools/acme/req.toml" "${ROOT}/etc/acme/req.toml.rpmnew"
out="$(run_pu)"
if [[ "${out}" == *"sudoedit ${ROOT}/etc/acme/req.toml ${ROOT}/etc/acme/req.toml.rpmnew"* \
      && "${out}" != *"sudo cp -- ${ROOT}/usr/share/ai-tools/acme/req.toml"* ]]; then
    pass "with a .rpmnew waiting, the merge uses it and does not recreate one"
else
    fail "the merge did not use the waiting .rpmnew: ${out}"
fi
rm -f "${ROOT}/etc/acme/req.toml.rpmnew"
printf 'pin = 2\n[features]\nauto_start = true\n' > "${ROOT}/etc/acme/req.toml"
out="$(run_pu)"
if [[ "${out}" != *"keys this release ships"* ]]; then
    pass "a file that sets every key is not reported, whatever its values"
else
    fail "a file setting every key was reported: ${out}"
fi
# The key report runs after the removal question, so its merge source is what the cleanup left. key_block: the lines
# of the key report's block, from its headline to the next one. The headline's second line, the file's path, is
# flush-left too, so the block ends at the next flush-left line after it.
key_block() {
    awk '/keys this release ships that the file does not set/ { on = 1; path = 1; print; next }
         on && path { path = 0; print; next } on && /^[^ ]/ { exit } on' <<< "${out}"
}
REQ="${ROOT}/etc/acme/req.toml"; REQ_REF="${ROOT}/usr/share/ai-tools/acme/req.toml"
# The cleanup removes an identical .rpmnew; the block then copies the reference to that name and merges with it.
# The fixture agent's directory is not one the command walks for copies, so the removal question is wrapped to remove
# the .rpmnew as a confirmed cleanup does, which shows the block reads the state the cleanup leaves.
printf 'pin = 2\n' > "${REQ}"; cp "${REQ}" "${REQ}.rpmnew"
pu_sourced "eval \"real_\$(declare -f _ai_tools_admin__confirm_and_remove_spent_copies)\"
    _ai_tools_admin__confirm_and_remove_spent_copies() { real__ai_tools_admin__confirm_and_remove_spent_copies \"\$@\"; rm -f $(printf '%q' "${REQ}.rpmnew"); }"
if [[ ! -e "${REQ}.rpmnew" && "$(key_block)" == *"sudo cp -- ${REQ_REF} ${REQ}.rpmnew"* \
      && "$(key_block)" == *"sudoedit ${REQ} ${REQ}.rpmnew"* && -f "${REQ_REF}" ]]; then
    pass "after the identical .rpmnew is removed, the key report copies the reference to that name and merges with it"
else
    fail "the key report after the cleanup: ${out}"
fi
# A kept .rpmnew with a line of its own and without the key: neither a copy nor a merge command for the keys,
# and the copy is as it was.
printf 'pin = 2\nextra = 1\n' > "${REQ}.rpmnew"; cp "${REQ}.rpmnew" "${TESTDIR}/pre.req.rpmnew"
out="$(run_pu)"
if [[ "$(key_block)" == *"${REQ}.rpmnew does not contain all the missing keys."* \
      && "$(key_block)" != *"sudo cp"* && "$(key_block)" != *"sudoedit"* ]] \
        && cmp -s "${REQ}.rpmnew" "${TESTDIR}/pre.req.rpmnew"; then
    pass "a kept .rpmnew without the key takes neither a copy nor a merge command for the keys, and is as it was"
else
    fail "a kept .rpmnew lacking the key: $(key_block)"
fi
# A dangling link at the .rpmnew's name: the copy test refuses it, so the review is printed with neither command.
rm -f "${REQ}.rpmnew"; ln -s "${ROOT}/absent" "${REQ}.rpmnew"
out="$(run_pu)"
if [[ "$(key_block)" == *"restore it by hand"* && "$(key_block)" != *"sudo cp"* && "$(key_block)" != *"sudoedit"* ]]; then
    pass "a dangling link at the managed file's .rpmnew takes the review, with neither a copy nor a merge command"
else
    fail "a dangling link at the managed .rpmnew: $(key_block)"
fi
rm -f "${REQ}.rpmnew"

# ── (E9) `--check`: one row per finding, no output when clean, and no write ──────────────────────────────────
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
mkdir -p "${ROOT}/etc/ai-tools/prompts"
: > "${ROOT}/etc/ai-tools/prompts/prompt.md"; : > "${ROOT}/etc/ai-tools/prompts/prompt.md.rpmnew"
: > "${SETTINGS}.20200101-1.bak"
run_check
if [[ -z "${out}" && "${check_rc}" == 0 ]]; then
    pass "a host with nothing to act on prints nothing and exits 0 under --check"
else
    fail "a clean host was reported under --check (exit ${check_rc}): ${out}"
fi
run_check --all
if [[ "${check_rc}" == 0 ]] && has_finding MSG-J3X7 "${ROOT}/etc/ai-tools/prompts/prompt.md.rpmnew" rpmnew-residual "" "" \
        && has_finding MSG-W8F8 "${SETTINGS}.20200101-1.bak" copy-kept "" "" && stream_is_well_formed; then
    pass "--all adds the identical copy and the kept backup as info rows with an empty item, and the exit stays 0"
else
    fail "--all did not list the no-action findings, or changed the exit (exit ${check_rc}): ${out}"
fi

reset_root
jq 'del(.hooks.PreToolUse) | del(.permissions.ask)' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
mkdir -p "${ROOT}/usr/local/lib/ai-tools/typesafe"
: > "${ROOT}/usr/local/lib/ai-tools/typesafe/decide.mjs"
: > "${ROOT}/etc/codex/gone.toml.rpmnew"
cp "${SETTINGS}" "${TESTDIR}/pre-check.json"
shipped_cmd="$(jq -r '.hooks.PreToolUse[0].hooks[0].command' "${SHIPPED_SETTINGS}")"
run_check
if [[ "${check_rc}" == 4 ]] \
        && has_finding MSG-F2G7 "${SETTINGS}" hook-missing "PreToolUse: ${shipped_cmd}" 'PreToolUse\t'"${shipped_cmd}" \
        && has_finding MSG-E9V5 "${SETTINGS}" ask-missing 'Bash(node /usr/local/lib/ai-tools/typesafe/decide.mjs *)' \
            'Bash(node /usr/local/lib/ai-tools/typesafe/decide.mjs *)' \
        && has_finding MSG-K8D2 "${ROOT}/etc/codex/gone.toml.rpmnew" rpmnew-orphan "the file it belongs to is gone" ""; then
    pass "each finding is one row under its code, with the hook's event and command and the ask entry as items, and the run exits 4"
else
    fail "--check did not report the pending merge, the missing ask entry and the orphan (exit ${check_rc}): ${out}"
fi
if stream_is_well_formed; then
    pass "the stream is the declared header and one eleven-field row per finding, with no other text"
else
    fail "--check printed a line outside the stream's shape: ${out}"
fi
if cmp -s "${SETTINGS}" "${TESTDIR}/pre-check.json" && [[ "$(sidecars "${SETTINGS}")" == 0 ]]; then
    pass "--check writes nothing: the file is byte-identical and gains no backup"
else
    fail "--check changed settings.json or left a sidecar"
fi

# A shipped skill whose live copy is an empty directory is not offered to a session, so it needs attention; the same
# skill seeded at an older version is the operator's choice and appears under --all alone.
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
mkdir -p "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo" "${ROOT}/opt/ai-tools/skills/ai-tools-demo"
printf -- '---\nname: ai-tools-demo\nx-ai-tools-managed: true\nx-ai-tools-version: 2\n---\n' \
    > "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo/SKILL.md"
run_check
if [[ "${check_rc}" == 4 ]] && has_finding MSG-X6H5 "${ROOT}/opt/ai-tools/skills/ai-tools-demo" asset-missing \
        "not seeded -- sessions are not offered it" && grep -q $'\tasset-missing\tdirectory\t' <<< "${out}"; then
    pass "a shipped skill whose live directory is empty is reported missing, as a directory"
else
    fail "an empty live skill directory was not reported (exit ${check_rc}): ${out}"
fi
sed 's/version: 2/version: 1/' "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo/SKILL.md" \
    > "${ROOT}/opt/ai-tools/skills/ai-tools-demo/SKILL.md"
run_check --all
if has_finding MSG-R6B2 "${ROOT}/opt/ai-tools/skills/ai-tools-demo" asset-outdated "v1 live, v2 shipped" \
        && ! grep -q asset-missing <<< "${out}"; then
    pass "a live skill older than the shipped one is listed under --all as outdated"
else
    fail "an outdated live skill was not listed under --all: ${out}"
fi

# The skills directory of the first enabled agent that declares one, read from the host's manifests
# as "agent<TAB>directory"; the cases that place a link there skip where no enabled agent declares one.
agent_dirs="$(bash -c 'source /usr/local/lib/ai-tools/control-plane.lib.sh 2>/dev/null || exit 0
    ai_tools_control_plane__list_agent_asset_dirs skills_dir' 2>/dev/null || true)"
agent_name=""; agent_skills_dir=""
IFS=$'\t' read -r agent_name agent_skills_dir <<< "${agent_dirs%%$'\n'*}" || true

# An agent's config directory is group-writable, so the sandbox account can plant the skill link itself, and its target
# is printed on root's terminal. A target carrying a terminal escape reaches the report with the control bytes replaced.
cp "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo/SKILL.md" "${ROOT}/opt/ai-tools/skills/ai-tools-demo/SKILL.md"
if [[ -z "${agent_skills_dir}" ]]; then
    skip "a planted skill link's target" "no enabled agent on this host declares a skills directory"
else
    planted_link="${ROOT}${agent_skills_dir}/ai-tools-demo"
    mkdir -p "${planted_link%/*}"
    ln -sfn $'/tmp/planted\e]0;title\a' "${planted_link}"
    run_check
    if [[ "${out}" != *$'\e'* && "${out}" != *$'\a'* ]] \
            && has_finding MSG-N9S4 "${planted_link}" asset-unlinked "${agent_name}: points at /tmp/planted?]0;title?"; then
        pass "a planted skill link's target is printed with its control bytes replaced"
    else
        fail "a planted skill link's target reached the report unsanitized: $(printf '%q' "${out}")"
    fi
fi

# A row's subject-type is what is at its subject: an agent's link is `link` whether it points elsewhere or is absent,
# and a real file in its place reads as the file it is. The asset-missing case on ai-tools-demo, its empty live copy
# read as a directory, is the control. The agent's skills directory comes from the host's enabled manifests.

# subject_type_of <finding> <subject> : the subject-type of the row carrying <finding> about <subject>.
subject_type_of() {
    awk -F '\t' -v f="$1" -v s="$2" 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["finding"] == f && $col["subject"] == s { print $col["subject-type"] }' <<< "${out}"
}
if [[ -z "${agent_skills_dir}" ]]; then
    skip "the subject-type of an agent's skill link" "no enabled agent on this host declares a skills directory"
else
    agent_link="${ROOT}${agent_skills_dir}/ai-tools-demo"
    mkdir -p "${agent_link%/*}"; rm -rf "${agent_link}"
    ln -s /tmp/elsewhere "${agent_link}"; run_check
    [[ "$(subject_type_of asset-unlinked "${agent_link}")" == link ]] \
        && pass "asset-unlinked about a link pointing elsewhere: subject-type link" \
        || fail "a link pointing elsewhere: '$(subject_type_of asset-unlinked "${agent_link}")': ${out}"
    rm -f "${agent_link}"; run_check
    [[ ! -e "${agent_link}" && ! -L "${agent_link}" && "$(subject_type_of asset-unlinked "${agent_link}")" == link ]] \
        && pass "asset-unlinked about an absent link: subject-type link, the type the path will hold" \
        || fail "an absent link: '$(subject_type_of asset-unlinked "${agent_link}")': ${out}"
    printf 'mine\n' > "${agent_link}"; run_check --all
    [[ -f "${agent_link}" && "$(subject_type_of asset-overridden "${agent_link}")" == file ]] \
        && pass "asset-overridden about a real file at the agent's link: subject-type file" \
        || fail "a real file at the agent's link: '$(subject_type_of asset-overridden "${agent_link}")': ${out}"
    rm -f "${agent_link}"
fi

for bad in "--all" "--format tsv" "--check --format json" "--check --bogus"; do
    # shellcheck disable=SC2086  # each case is a word list on purpose
    if bad_out="$(setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade ${bad} \
            < /dev/null 2>&1)"; then
        fail "system post-upgrade ${bad} was accepted"
    else
        assert_msg MSG-S9M6 "${bad_out}" "system post-upgrade ${bad} is refused"
    fi
done

# ── (F) The sudoers grant: shown, never adopted ──────────────────────────────────────────────
reset_root
printf '%%ai-ops ALL=(ai-tools:ai-tools) NOPASSWD: /opt/ai-tools/bin/ai-tools-run\n' > "${SUDOERS}"
printf '%%ai-ops ALL=(ALL) NOPASSWD: ALL\n' > "${SUDOERS}.rpmnew"
cp "${SUDOERS}" "${TESTDIR}/pre.sudoers"
out="$(run_pu)"
if cmp -s "${SUDOERS}" "${TESTDIR}/pre.sudoers"; then
    pass "the deployed sudo grant is never rewritten from a .rpmnew"
else
    fail "adopted a packaged sudoers file without the operator"
fi
if [[ -f "${SUDOERS}.rpmnew" && "${out}" == *"visudo -c -f"* ]]; then
    pass "the packaged grant is shown with the check to run before adopting it"
else
    fail "the sudoers copy was dropped or shown without its verification step"
fi

# ── (H) Provider lists an earlier release wrote bare: rewritten on every run ─────────────────
# The one rewrite the command makes to operator.conf, with no .rpmnew waiting: `--check` names each key the run would
# rewrite and each name it cannot, and writes nothing; the run rewrites the mappable key after a backup and leaves
# the other as written, named; a second `--check` names only what is left. The installed names come from fixture
# directories through the resolver's root-only hooks.
reset_root
mkdir -p "${TESTDIR}/kinds/agents.d" "${TESTDIR}/kinds/integrations.d" "${TESTDIR}/kinds/filters.d"
touch "${TESTDIR}/kinds/agents.d/acme.conf" "${TESTDIR}/kinds/filters.d/base.rules"
printf '%s\n' '# host options' 'OPERATORS=[]' 'AI_TOOLS_AGENTS=[acme]' 'AI_TOOLS_INTEGRATIONS=[nosuch]' \
    'AI_TOOLS_FILTERS=[core]' > "${CONF}"
chmod 0644 "${CONF}"; cp "${CONF}" "${TESTDIR}/pre.operator.conf"
kinds_env=(AI_TOOLS_AGENTS_DIR="${TESTDIR}/kinds/agents.d" AI_TOOLS_INTEGRATIONS_DIR="${TESTDIR}/kinds/integrations.d"
           AI_TOOLS_FILTERS_DIR="${TESTDIR}/kinds/filters.d")
check_rc=0
out="$(setsid env "${kinds_env[@]}" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade --check \
    < /dev/null 2>&1)" || check_rc=$?
if [[ "${check_rc}" == 4 ]] \
        && has_finding MSG-P5K4 "${CONF}" list-unmigrated 'AI_TOOLS_AGENTS: [acme] -> [agent-acme]' AI_TOOLS_AGENTS \
        && has_finding MSG-S3D8 "${CONF}" list-unmigratable 'AI_TOOLS_INTEGRATIONS: nosuch' 'AI_TOOLS_INTEGRATIONS\tnosuch' \
        && has_finding MSG-P5K4 "${CONF}" list-unmigrated 'AI_TOOLS_FILTERS: [core] -> [filter-base]' AI_TOOLS_FILTERS; then
    pass "--check names each list it would rewrite by key and each name it cannot by key and name, and exits 4"
else
    fail "--check over bare provider lists (exit ${check_rc}): ${out}"
fi
if cmp -s "${CONF}" "${TESTDIR}/pre.operator.conf" && [[ "$(sidecars "${CONF}")" == 0 ]]; then
    pass "--check leaves the bare lists as written and takes no backup"
else
    fail "--check changed operator.conf or left a sidecar"
fi
out="$(setsid env "${kinds_env[@]}" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade \
    < /dev/null 2>&1 || true)"
if [[ "$(tr '\n' '|' < "${CONF}")" == '# host options|OPERATORS=[]|AI_TOOLS_AGENTS=[agent-acme]|AI_TOOLS_INTEGRATIONS=[nosuch]|AI_TOOLS_FILTERS=[filter-base]|' ]]; then
    pass "the run rewrites each mappable list and leaves the unmappable one as written, with no .rpmnew waiting"
else
    fail "the run left operator.conf as '$(tr '\n' '|' < "${CONF}")'"
fi
if [[ "$(sidecars "${CONF}")" == 1 && "${out}" == *"[agent-acme]"* && "${out}" == *"nosuch"* ]]; then
    pass "the run takes one backup and reports the rewrite and the name it left"
else
    fail "the run's backup or report: $(sidecars "${CONF}") sidecar(s), output ${out}"
fi
check_rc=0
out="$(setsid env "${kinds_env[@]}" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade --check \
    < /dev/null 2>&1)" || check_rc=$?
if [[ "${check_rc}" == 4 && "$(grep -c . <<< "${out}")" == 2 ]] \
        && has_finding MSG-S3D8 "${CONF}" list-unmigratable 'AI_TOOLS_INTEGRATIONS: nosuch'; then
    pass "after the run --check names only the name left to edit by hand"
else
    fail "--check after the run (exit ${check_rc}): ${out}"
fi

# ── (H2) A provider list the grammar refuses is named: AI_TOOLS_FILTERS turns filtering off ────
# A list the grammar refuses reads as the empty list, and for AI_TOOLS_FILTERS no launch refuses on it, so `--check`
# names it under MSG-K3R7 by key and exits 4; the same file with the list written whole is the control, with no finding.
reset_root
printf '%s\n' '# host options' 'OPERATORS=[]' 'AI_TOOLS_FILTERS=[filter-base, filter-dotnet' > "${CONF}"
chmod 0644 "${CONF}"
check_rc=0
out="$(setsid env "${kinds_env[@]}" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade --check \
    < /dev/null 2>&1)" || check_rc=$?
if [[ "${check_rc}" == 4 ]] && has_finding MSG-K3R7 "${CONF}" list-invalid \
        'AI_TOOLS_FILTERS: not a valid list, so it reads as the empty list -- write it as [<kind>-<name>, <kind>-<name>]' \
        AI_TOOLS_FILTERS; then
    pass "--check names a provider list the grammar refuses by key, and exits 4"
else
    fail "--check over a refused AI_TOOLS_FILTERS list (exit ${check_rc}): ${out}"
fi
printf '%s\n' '# host options' 'OPERATORS=[]' 'AI_TOOLS_FILTERS=[filter-base, filter-dotnet]' > "${CONF}"
check_rc=0
out="$(setsid env "${kinds_env[@]}" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade --check \
    < /dev/null 2>&1)" || check_rc=$?
if grep -q 'list-invalid' <<< "${out}"; then
    fail "control: a valid AI_TOOLS_FILTERS list was named list-invalid: ${out}"
else
    pass "control: the same list written whole is not named"
fi

# ── (I) A walk that fails: an error row under `--check`, and an interactive run that does not remove a copy ──
# Discovery walks each configuration directory with find, NUL-separated, so a walk's exit is what says the reading was
# complete. find is a shell function defined after the helper is sourced, since a root helper sets its own PATH
# (cli.rule.md, ref-section-g7c8), and the rows' detail carries the stub's exit status, which shows the function is
# the find that ran. The registry's own copy names are read without find, so the identical settings.json.rpmnew is still
# found: spent, and kept by a run whose discovery did not complete, as is a root-held merge copy the prune would
# otherwise remove. pu_with_failed_find [--check]: run the sourced helper with find exiting 7 (pu_sourced).
pu_with_failed_find() { pu_sourced 'find() { return 7; }' "$@"; }
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
printf 'OPERATORS="root"\n' > "${CONF}"
printf 'OPERATORS="root"\n' > "${CONF}.rpmnew-merge"; chmod 600 "${CONF}.rpmnew-merge"
pu_with_failed_find --check
if [[ "${check_rc}" == 5 ]] \
        && has_finding MSG-Y3J5 "${ROOT}/opt/ai-tools/.claude" error "the walk under ${ROOT}/opt/ai-tools/.claude exited 7" copies \
        && has_finding MSG-Y3J5 "${ROOT}/etc/ai-tools" error "the walk under ${ROOT}/etc/ai-tools exited 7" copies \
        && grep -q $'\tunreadable\terror\tdirectory\t' <<< "${out}"; then
    pass "a walk that exits non-zero is an unreadable error row naming the directory, and --check exits 5"
else
    fail "a failing walk was not reported as unreadable (exit ${check_rc}): ${out}"
fi
pu_with_failed_find
if [[ "${check_rc}" == 5 && "${out}" == *"could not all be listed (the walk exited 7)"* \
      && "${out}" != *"Spent and superseded"* && "${out}" != *"sudo rm"* && "${out}" != *"• removed"* \
      && -f "${SETTINGS}.rpmnew" && -f "${CONF}.rpmnew-merge" ]]; then
    assert_msg MSG-D5D2 "${out}" "the interactive run names the walk that did not complete"
    pass "a run whose walk failed exits 5, asks no removal question, prints no removal and leaves the merge copy"
else
    fail "a run whose walk failed (exit ${check_rc}): ${out}"
fi
# The copy walks alone fail, so the merge copies' walk lists the root-held merge copy: the prune is not called,
# which a wrapper recording each call shows, and the kept operator.conf block, a key added over an older accepted copy,
# does not print a removal. The control is the same fixture with every walk completing, where the prune runs and removes
# the copy.
kept_group() {
    reset_root
    cp "${SHIPPED_SETTINGS}" "${SETTINGS}"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
    printf 'OPERATORS="root"\n' > "${CONF}"
    printf '#OPERATORS=[]\n' > "${CONF}.20240101-1.shipped"; touch -d 2024-01-01 "${CONF}.20240101-1.shipped"
    printf '#OPERATORS=[]\n#NEW_OPTION=1\n' > "${CONF}.rpmnew"
    printf 'OPERATORS="root"\n' > "${SETTINGS}.rpmnew-merge"; chmod 600 "${SETTINGS}.rpmnew-merge"
}
prune_recorder="eval \"real_\$(declare -f _pu_prune_merge_copies)\"
    _pu_prune_merge_copies() { printf 'prune\n' >> $(printf '%q' "${TESTDIR}/prune.log"); real__pu_prune_merge_copies \"\$@\"; }"
kept_group
pu_sourced "find() { local a; for a in \"\$@\"; do [[ \"\${a}\" == '*.rpmnew' ]] && return 7; done; command find \"\$@\"; }
    ${prune_recorder}"
if [[ "${check_rc}" == 5 && ! -e "${TESTDIR}/prune.log" && -f "${SETTINGS}.rpmnew-merge" && -f "${SETTINGS}.rpmnew" \
      && "${out}" != *"sudo rm"* && "${out}" == *"copies kept -- the check did not complete"* ]]; then
    pass "a run whose copy walks failed does not call the prune, and its kept group prints no removal"
else
    fail "a run whose copy walks alone failed (exit ${check_rc}, prune $(cat "${TESTDIR}/prune.log" 2>/dev/null)): ${out}"
fi
kept_group
pu_sourced "${prune_recorder}"
if [[ "$(cat "${TESTDIR}/prune.log" 2>/dev/null)" == prune && ! -e "${SETTINGS}.rpmnew-merge" \
      && "${out}" == *"sudo rm -f -- ${CONF}.20240101-1.shipped &&"* ]]; then
    pass "control: with every walk complete the prune runs once and the kept group prints its removals"
else
    fail "control: a complete discovery (exit ${check_rc}, prune $(cat "${TESTDIR}/prune.log" 2>/dev/null)): ${out}"
fi
rm -f "${TESTDIR}/prune.log"
# A failing walk for the merge copies alone keeps the spent copy, and no file is removed.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
printf 'OPERATORS="root"\n' > "${CONF}.20200101-1.shipped-merge"; chmod 600 "${CONF}.20200101-1.shipped-merge"
pu_sourced "find() { local a; for a in \"\$@\"; do [[ \"\${a}\" == '*.shipped-merge' ]] && return 7; done; command find \"\$@\"; }"
if [[ "${check_rc}" == 5 && -f "${CONF}.rpmnew" && -f "${CONF}.20200101-1.shipped-merge" && "${out}" != *"• removed"* \
      && "${out}" != *"Spent and superseded"* ]]; then
    assert_msg MSG-D5D2 "${out}" "the merge-copy walk that did not complete is named"
    pass "a failing walk for the merge copies alone keeps the spent copy and removes nothing, at exit 5"
else
    fail "a failing walk for the merge copies alone (exit ${check_rc}): ${out}"
fi
# A collector that exits non-zero, and one that writes an `error` line, leave discovery incomplete: exit 5
# and the identical copy kept. The asset collector is replaced after the helper loads.
collector_stubs=('_pu_assets() { return 7; }' "_pu_assets() { printf 'error\tdirectory\t%s\tshared assets not checked\n' /x; }")
collector_labels=("exits 7 without output" "writes an error line")
for index in "${!collector_stubs[@]}"; do
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
    pu_sourced "${collector_stubs[index]}"
    if [[ "${check_rc}" == 5 && -f "${CONF}.rpmnew" && "${out}" != *"Spent and superseded"* ]]; then
        pass "an asset collector that ${collector_labels[index]} leaves the identical copy kept at exit 5"
    else
        fail "an asset collector that ${collector_labels[index]} (exit ${check_rc}): ${out}"
    fi
done
# A reader that fails inside a collector is the collector's failure: the managed-file reader under _pu_managed_pairs,
# and the agents' asset directory resolver under _pu_assets, each at status 7, exit 5 in the interactive run and write
# an `error` row under `--check`, and the identical copy is kept. The asset fixture is one managed orientation text
# with its live copy, the shape that reaches the resolver; control-plane.lib.sh is loaded first, so its include guard
# keeps the collector's own source of it from replacing the stub.
reader_stubs=(
    "ai_tools_providers__list_installed_agents() { printf 'acme\tacme-pkg\tacme\n'; }
     ai_tools_providers__list_agent_managed_files() { return 7; }"
    "source /usr/local/lib/ai-tools/control-plane.lib.sh
     ai_tools_control_plane__list_agent_memory_targets() { return 7; }"
)
reader_rows=(managed-pairs shared-assets)
reader_details=("the managed-file reader for acme exited with status 7" "the resolver exited 7")
for index in "${!reader_stubs[@]}"; do
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
    mkdir -p "${ROOT}/usr/share/ai-tools/orientation" "${ROOT}/opt/ai-tools/orientation"
    printf 'x-ai-tools-managed: true\n' > "${ROOT}/usr/share/ai-tools/orientation/AGENTS.md"
    cp "${ROOT}/usr/share/ai-tools/orientation/AGENTS.md" "${ROOT}/opt/ai-tools/orientation/AGENTS.md"
    pu_sourced "${reader_stubs[index]}" --check
    check_status="${check_rc}"; check_out="${out}"
    pu_sourced "${reader_stubs[index]}"
    if [[ "${check_status}" == 5 && "$(out="${check_out}"; count_rows error)" -ge 1 && "${check_rc}" == 5 \
          && -f "${CONF}.rpmnew" && "${out}" != *"Spent and superseded"* && "${check_out}" == *"${reader_details[index]}"* ]]; then
        pass "a reader at status 7 inside the ${reader_rows[index]} collector is an error under --check and exit 5 interactively, the copy kept"
        [[ "${reader_rows[index]}" != shared-assets ]] || {
            if grep -qE $'\tthe assets collector failed \\(exit status [0-9]+\\)$' <<< "${check_out}"; then
                pass "the assets collector's own row gives its exit status"
            else
                fail "the assets collector's own row: ${check_out}"
            fi
        }
    else
        fail "a reader at status 7 inside the ${reader_rows[index]} collector (exit ${check_status} and ${check_rc}): ${check_out} ${out}"
    fi
done
# A provider reader's own status and its refusals reach the managed-pairs collector, each beside an unrelated identical
# pair whose removal shows the cleanup ran: a read of the manifest's managed_files that returns 2, and a managed file
# named outside /etc/acme, which the reader refuses on stderr, each exit 5 with the pair kept and an `error` row naming
# the reader or the refusal under `--check`, ahead of the rows of the pairs it did list: none for the read at 2,
# the key-missing row of /etc/acme/req.toml for the refusal. The control, the manifest read whole, removes the pair
# and reports the key the managed file lacks. mf_group <managed_files>: the acme agent and its file, and the pair.
mf_group() {
    reset_root
    mkdir -p "${ROOT}/usr/local/lib/ai-tools/agents.d" "${ROOT}/usr/share/ai-tools/acme" "${ROOT}/etc/acme"
    chmod 0755 "${ROOT}/usr/local/lib/ai-tools/agents.d"
    printf 'npm_package=@acme/agent\nlauncher=acme\ndefault_enable=no\nmanaged_files=%s\n' "$1" \
        > "${ROOT}/usr/local/lib/ai-tools/agents.d/acme.conf"
    chmod 0644 "${ROOT}/usr/local/lib/ai-tools/agents.d/acme.conf"
    printf 'pin = 1\nadded = 2\n' > "${ROOT}/usr/share/ai-tools/acme/req.toml"; printf 'pin = 1\n' > "${ROOT}/etc/acme/req.toml"
    printf 'A=1\n' > "${VALUE_FILE}"; cp "${VALUE_FILE}" "${VALUE_FILE}.rpmnew"
}
field_stub='eval "real_$(declare -f ai_tools_providers__read_agent_manifest_field)"
    ai_tools_providers__read_agent_manifest_field() { [[ "$2" == managed_files ]] && return 2; real_ai_tools_providers__read_agent_manifest_field "$@"; }'
refusal_detail="skipping the managed file /etc/other/x.toml of acme: not a plain filename directly under /etc/acme/ (MSG-N4W6)"
mf_values=(/etc/acme/req.toml '[/etc/acme/req.toml, /etc/other/x.toml]')
mf_stubs=("${field_stub}" ':')
mf_details=("the managed-file reader for acme exited with status 2" "${refusal_detail}")
mf_lines=("  The managed-file reader for acme exited with status 2." "    ${refusal_detail}")
mf_remedies=("All baseline copies were kept. Run atr admin system post-upgrade again."
    "All baseline copies were kept. Correct the manifest entry, then run atr admin system post-upgrade again.")
mf_labels=("a managed_files read at status 2" "a managed file the reader refuses")
mf_key_rows=(0 1)
for index in "${!mf_values[@]}"; do
    mf_group "${mf_values[index]}"
    pu_sourced "${mf_stubs[index]}" --check
    check_status="${check_rc}"; check_out="${out}"
    pu_sourced "${mf_stubs[index]}"
    if [[ "${check_status}" == 5 ]] && (out="${check_out}"; has_finding MSG-Y3J5 "${ROOT}/etc" error "${mf_details[index]}" managed-pairs) \
            && [[ "$(out="${check_out}"; count_rows key-missing)" == "${mf_key_rows[index]}" \
                  && "${check_rc}" == 5 && -f "${VALUE_FILE}.rpmnew" \
                  && "$(grep -A3 -xF 'MSG-G4B7' <<< "${out}" || true)" == *$'\n'"${mf_lines[index]}"$'\n'"  ${mf_remedies[index]}" ]]; then
        assert_msg MSG-G4B7 "${out}" "${mf_labels[index]} is named interactively"
        pass "${mf_labels[index]} is an error row naming it at exit 5 and keeps the identical pair at exit 5"
    else
        fail "${mf_labels[index]} (exit ${check_status} and ${check_rc}): ${check_out} ${out}"
    fi
done
mf_group /etc/acme/req.toml
run_check
check_status="${check_rc}"; check_out="${out}"
run_pu_rc
if [[ "${check_status}" == 4 ]] && (out="${check_out}"; has_finding MSG-K5H2 "${ROOT}/etc/acme/req.toml" key-missing added added) \
        && [[ "${pu_rc}" == 4 && ! -e "${VALUE_FILE}.rpmnew" ]]; then
    pass "control: the manifest read whole reports the missing key and the pair is removed"
else
    fail "control: the managed-file reader over a whole manifest (exit ${check_status} and ${pu_rc}): ${check_out} ${out}"
fi
# A key list that does not read is a comparison that did not complete, named in the form the options and the comments
# comparisons take: the two files, and `a file` for the one that did not read, since the reader does not say which.
# The first case fails every read with no package copy beside the live file, so the line does not say that one is kept;
# the second fails the read of a waiting copy alone, which the line says is kept and which the run leaves.
key_reader_stubs=('_ai_tools_providers__read_toml_keys() { return 2; }'
    'eval "real_$(declare -f _ai_tools_providers__read_toml_keys)"
     _ai_tools_providers__read_toml_keys() { [[ "$1" != *.rpmnew ]] || return 2; real__ai_tools_providers__read_toml_keys "$@"; }')
comparison_paths=("${ROOT}/etc/acme/req.toml" "${ROOT}/etc/acme/req.toml.rpmnew")
comparison_endings=("" " -- the .rpmnew is kept")
for index in "${!key_reader_stubs[@]}"; do
    mf_group /etc/acme/req.toml
    (( index == 0 )) || cp "${ROOT}/etc/acme/req.toml" "${ROOT}/etc/acme/req.toml.rpmnew"
    waiting_copy=absent; [[ ! -e "${ROOT}/etc/acme/req.toml.rpmnew" ]] || waiting_copy=present
    pu_sourced "${key_reader_stubs[index]}"
    copy_after=absent; [[ ! -e "${ROOT}/etc/acme/req.toml.rpmnew" ]] || copy_after=present
    if [[ "${check_rc}" == 5 && "${out}" != *"keys were not compared"* && "${copy_after}" == "${waiting_copy}" \
          && "${waiting_copy}" == "$( (( index == 0 )) && printf absent || printf present )" ]] \
            && grep -qE "could not compare the keys in ${comparison_paths[index]} and ${ROOT}/usr/share/ai-tools/acme/req\.toml because a file could not be read${comparison_endings[index]}\$" <<< "${out}"; then
        assert_msg MSG-X6N4 "${out}" "the keys comparison of ${comparison_paths[index]##*/} that did not complete is named"
        pass "a key list that does not read names the two files compared, at exit 5 (${comparison_paths[index]##*/})"
    else
        fail "a key list that does not read (${comparison_paths[index]##*/}, exit ${check_rc}): ${out}"
    fi
done
# A collector that fails is one error row naming it and its exit status, in the form a failed cmp takes.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"
pu_sourced 'ai_tools_providers__plan_kind_migration() { return 3; }' --check
if [[ "${check_rc}" == 5 ]] && has_finding MSG-Y3J5 "${CONF}" error "the kind-plan collector failed (exit status 3)" kind-plan; then
    pass "a provider-name plan that fails is an error row with its exit status"
else
    fail "a provider-name plan that fails (exit ${check_rc}): ${out}"
fi
# The kept copies' sort is read with its status: the four-key sort at 7 is an error row and exit 5
# under `--check --all`, with no copy-kept row, and keeps the identical pair interactively at exit 5; with the sort
# intact the row is back.
sort_stub='sort() { if [[ " $* " == *" -k4,4n "* && " $* " != *" -k5"* ]]; then return 7; fi; command sort "$@"; }'
kept_sort_group() {
    reset_root
    printf 'A=1\n' > "${VALUE_FILE}"; cp "${VALUE_FILE}" "${VALUE_FILE}.rpmnew"; printf 'A=0\n' > "${VALUE_FILE}.20241105-1.bak"
}
kept_sort_group
pu_sourced "${sort_stub}" --check --all
check_status="${check_rc}"; check_out="${out}"
pu_sourced "${sort_stub}"
if [[ "${check_status}" == 5 ]] && (out="${check_out}"; has_finding MSG-Y3J5 "${ROOT}" error "could not list all kept copies" kept-copies \
            && ! has_row copy-kept "${VALUE_FILE}.20241105-1.bak") \
        && [[ "${check_rc}" == 5 && -f "${VALUE_FILE}.rpmnew" ]]; then
    pass "a kept-copy sort at 7 is an error row without the copy-kept row, and keeps the identical pair, each at exit 5"
else
    fail "a kept-copy sort at 7 (exit ${check_status} and ${check_rc}): ${check_out} ${out}"
fi
kept_sort_group
run_check --all
if [[ "${check_rc}" == 0 ]] && has_row copy-kept "${VALUE_FILE}.20241105-1.bak"; then
    pass "control: with the sort intact the copy-kept row is back"
else
    fail "control: the kept-copy sort intact (exit ${check_rc}): ${out}"
fi
# The comment comparison reads each file's prose with its status: prose that does not read is an error row
# under `--check` and an incomplete comparison interactively, each at exit 5 with the copy kept, where it would read
# as two equal empty streams; the control writes the rpmnew-differs row for a reworded comment.
reset_root
printf '# old wording\nA=1\n' > "${VALUE_FILE}"; printf '# new wording\nA=1\n' > "${VALUE_FILE}.rpmnew"
pu_sourced '_pu_prose() { return 2; }' --check
check_status="${check_rc}"; check_out="${out}"
pu_sourced '_pu_prose() { return 2; }'
if [[ "${check_status}" == 5 ]] \
        && (out="${check_out}"; has_finding MSG-Y3J5 "${VALUE_FILE}" error "comments not compared: ${VALUE_FILE} could not be read" comments \
            && ! has_row rpmnew-differs "${VALUE_FILE}") \
        && [[ "${check_rc}" == 5 && -f "${VALUE_FILE}.rpmnew" \
              && "${out}" == *"could not compare the comments in ${VALUE_FILE} and ${VALUE_FILE}.rpmnew because ${VALUE_FILE} could not be read -- the copy is kept"* ]]; then
    assert_msg MSG-X6N4 "${out}" "comment prose that does not read is named"
    pass "prose that does not read is an error row under --check and an incomplete comparison interactively, each at exit 5"
else
    fail "prose that does not read (exit ${check_status} and ${check_rc}): ${check_out} ${out}"
fi
run_check
if [[ "${check_rc}" == 4 ]] && has_finding MSG-P4Q4 "${VALUE_FILE}" rpmnew-differs comments; then
    pass "control: a reworded comment is an rpmnew-differs row at exit 4"
else
    fail "control: a reworded comment under --check (exit ${check_rc}): ${out}"
fi
# A merge copy replaced after discovery listed it -- by another account's file, and by a directory -- is kept and named,
# and the prune removes the one still at the identity it read.
for replacement in foreign directory; do
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"
    printf 'OPERATORS="root"\n' > "${CONF}.rpmnew-merge"; chmod 600 "${CONF}.rpmnew-merge"
    printf 'OPERATORS="root"\n' > "${CONF}.20200101-1.shipped-merge"; chmod 600 "${CONF}.20200101-1.shipped-merge"
    q_merge="$(printf '%q' "${CONF}.rpmnew-merge")"
    if [[ "${replacement}" == foreign ]]; then
        swap="rm -f ${q_merge}; printf 'x\n' > ${q_merge}; chown 65534 ${q_merge}"
    else
        swap="rm -f ${q_merge}; mkdir ${q_merge}"
    fi
    pu_sourced "eval \"real_\$(declare -f _ai_tools_admin__confirm_and_remove_spent_copies)\"
        _ai_tools_admin__confirm_and_remove_spent_copies() { ${swap}; real__ai_tools_admin__confirm_and_remove_spent_copies \"\$@\"; }"
    if [[ -e "${CONF}.rpmnew-merge" && ! -e "${CONF}.20200101-1.shipped-merge" \
          && "${out}" == *"• kept ${CONF}.rpmnew-merge -- the file changed during this run"* \
          && "${out}" == *"• removed ${CONF}.20200101-1.shipped-merge"* && "${check_rc}" == 4 ]]; then
        pass "a merge copy replaced after discovery by a ${replacement} is kept and named, and an unchanged one is removed"
    else
        fail "a merge copy replaced after discovery by a ${replacement} (exit ${check_rc}): ${out}"
    fi
done
# The prune reads each removal's status: whichever of two removals fails, the first or the second, that merge copy
# stays, is named with its removal and fails the run at exit 1, and the other is removed; the control removes both
# at exit 0. The stub counts the removals of a merge copy, so the case does not depend on the order the walk listed
# them.
prune_pair() {
    reset_root
    printf 'x\n' > "${ROOT}/etc/ai-tools/x.conf.rpmnew-merge"; printf 'x\n' > "${ROOT}/etc/ai-tools/y.conf.20240101-1.shipped-merge"
    chmod 600 "${ROOT}/etc/ai-tools/x.conf.rpmnew-merge" "${ROOT}/etc/ai-tools/y.conf.20240101-1.shipped-merge"
}
q_count="$(printf '%q' "${TESTDIR}/rm.count")"
for failing in 1 2; do
    prune_pair; rm -f "${TESTDIR}/rm.count"
    pu_sourced "rm() {
        local a n
        for a in \"\$@\"; do
            [[ \"\${a}\" == *-merge ]] || continue
            n=\$(( \$(cat ${q_count} 2>/dev/null || printf 0) + 1 )); printf '%s' \"\${n}\" > ${q_count}
            (( n != ${failing} )) || return 1
        done
        command rm \"\$@\"; }"
    left=()
    for merge in x.conf.rpmnew-merge y.conf.20240101-1.shipped-merge; do
        [[ -e "${ROOT}/etc/ai-tools/${merge}" ]] && left+=("${ROOT}/etc/ai-tools/${merge}")
    done
    if [[ "${check_rc}" == 1 && "${#left[@]}" == 1 \
          && "${out}" == *"could not remove ${left[0]} -- this run did not use the previous merge copy"*"Remove it manually with:"* \
          && "${out}" == *"sudo rm -f -- ${left[0]}"* && "$(grep -c -- '• removed .*-merge -- this run did not use the previous merge copy' <<< "${out}")" == 1 ]]; then
        assert_msg MSG-X8S2 "${out}" "a merge copy the prune could not remove is named"
        pass "removal ${failing} of two failing leaves that merge copy named with its removal, the other removed, at exit 1"
    else
        fail "removal ${failing} of two failing (exit ${check_rc}, left ${left[*]-}): ${out}"
    fi
done
rm -f "${TESTDIR}/rm.count"
prune_pair
run_pu_rc
if [[ "${pu_rc}" == 0 && ! -e "${ROOT}/etc/ai-tools/x.conf.rpmnew-merge" && ! -e "${ROOT}/etc/ai-tools/y.conf.20240101-1.shipped-merge" ]]; then
    pass "control: both merge copies are removed at exit 0"
else
    fail "control: the prune over two merge copies (exit ${pu_rc}): ${out}"
fi
# The failed reading of a copy order holds back that file's removals. A failed directory walk does not print a removal
# for the pair the registry's names find; an order that does not read again at the block's close does not print one
# and exits 5; and an older copy replaced by a link while the question waits, then No, does not print a removal
# of the newest.
kept_group
pu_sourced 'find() { return 7; }'
if [[ "${check_rc}" == 5 && "${out}" != *"sudo rm"* && "${out}" == *"copies kept -- the check did not complete"* ]]; then
    pass "a failed directory walk prints no removal for the copies the registry's names find"
else
    fail "a failed directory walk over a kept group (exit ${check_rc}): ${out}"
fi
kept_group
pu_sourced "eval \"real_\$(declare -f ai_tools_conf__read_baseline_copies)\"
    ai_tools_conf__read_baseline_copies() { [[ -z \"\${AT_CLOSE-}\" ]] || return 1; real_ai_tools_conf__read_baseline_copies \"\$@\"; }
    eval \"real_\$(declare -f _ai_tools_admin__close_copy_block)\"
    _ai_tools_admin__close_copy_block() { AT_CLOSE=1; real__ai_tools_admin__close_copy_block \"\$@\"; unset AT_CLOSE; }"
if [[ "${check_rc}" == 5 && "${out}" != *"sudo rm -f -- ${CONF}"* && -f "${CONF}.rpmnew" && -f "${CONF}.20240101-1.shipped" ]]; then
    assert_msg MSG-V3X2 "${out}" "an order that does not read at the block's close is named"
    pass "an order that does not read at the block's close prints no removal for that file and exits 5"
else
    fail "an order failing at the block's close (exit ${check_rc}): ${out}"
fi
spent_pair_link() {
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
    printf 'B=b\n' > "${CONF}.20240101-1.shipped"; touch -d 2024-01-01 "${CONF}.20240101-1.shipped"
}
spent_pair_link
q_older="$(printf '%q' "${CONF}.20240101-1.shipped")"
pu_sourced "ai_tools_msg__confirm() { rm -f ${q_older}; ln -s /etc/hostname ${q_older}; return 1; }"
if [[ "${out}" != *"sudo rm -f -- ${CONF}.rpmnew"* && -f "${CONF}.rpmnew" && "${check_rc}" == 4 ]]; then
    assert_msg MSG-G7P9 "${out}" "an older copy replaced by a link before a No is named as a change"
    pass "an older copy replaced by a link while the question waits, then No, prints no removal of the newest"
else
    fail "an older copy replaced by a link before a No (exit ${check_rc}): ${out}"
fi
# A removal list ends at its first entry that takes a review, with the line asking for it to be reviewed first
# where newer copies follow. The removal matrix is replaced to give the middle entry a review.
# shellcheck disable=SC2016  # the body is the inner shell's
held_out="$(bash -c 'source "$1"
    _ai_tools_admin__can_offer_removal_command() {
        if [[ "$1" == */b ]]; then _AI_TOOLS_ADMIN__REMOVAL_REVIEW_ENTRY="regular file, owner x:y"; _AI_TOOLS_ADMIN__REMOVAL_REVIEW_TEXT="Review this entry by hand. A reason."; return 1; fi
        printf -v _AI_TOOLS_ADMIN__REMOVAL_COMMAND "sudo rm -f -- %q" "$1"
    }
    _ai_tools_admin__print_removal_list /p/a /p/b /p/c' _ "${HELPER}" 2>&1)" || true
if [[ "${held_out}" == $'      sudo rm -f -- /p/a\n      /p/b -- regular file, owner x:y\n      Review this entry by hand. A reason.\n      Review this entry before removing any newer copies.' ]]; then
    pass "a removal list ends at the entry that takes a review, which is to be reviewed before the newer copies"
else
    fail "a removal list over a review entry: $(printf '%q' "${held_out}")"
fi

# ── (J) What a reader takes as a baseline copy, and what the run prints for the rest ───────────────────────
# A copy is read only where root holds it, and the file beside it only where the same test holds. Every other entry
# under a copy's name is a copy-untrusted finding; a live file that fails the test is an error, with every copy beside
# it kept. A spent copy goes under one question with the copies it supersedes, and every command the run prints is held
# to the removal or the write matrix.
section "ai-tools-admin system post-upgrade: the baseline copies a reader takes (unit)"

# A copy another account wrote beside a root-held one: the file is compared with the root-held copy alone,
# and the planted copy is a finding of its own, not a merge source.
reset_root
jq 'del(.hooks.PreToolUse)' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
ROOT_COPY="${SETTINGS}.20250101-1.shipped"
jq '.permissions.deny += ["Bash(rootcopy:*)"]' "${SETTINGS}" > "${ROOT_COPY}"; touch -d 2025-01-01 "${ROOT_COPY}"
# The planted copy carries a deny rule of its own, so a run that read it would report a second rule-missing row.
PLANTED="${SETTINGS}.$(date +%Y%m%d)-1.shipped"
jq '.permissions.deny += ["Bash(planted:*)"]' "${SHIPPED_SETTINGS}" > "${PLANTED}"; chown 65534 "${PLANTED}"
[[ "$(stat -c %u "${PLANTED}")" == 65534 ]] || fail "setup: the planted copy is not another account's"
run_check --all
if [[ "${check_rc}" == 4 && "$(row_detail copy-untrusted "${PLANTED}")" == *"-- baseline copy refused ("*") -- contents not read" ]] \
        && has_finding MSG-Z8U4 "${SETTINGS}" rule-missing 'deny: Bash(rootcopy:*)' \
        && [[ "$(count_rows rule-missing)" == 1 && "$(count_rows hook-missing)" == 0 ]] \
        && ! has_row copy-kept "${PLANTED}"; then
    pass "a copy another account holds is copy-untrusted, and no hook-missing, rule-missing or copy-kept row comes from it"
else
    fail "a planted copy beside a root-held one under --check (exit ${check_rc}): ${out}"
fi
out="$(run_pu)"
if [[ "${out}" == *"installer copy: ${ROOT_COPY}"* && "${out}" == *"deny: Bash(rootcopy:*)"* \
      && "${out}" != *"+ PreToolUse"* && "${out}" == *"$(basename "${PLANTED}") -- untrusted baseline copy"* \
      && -f "${PLANTED}" ]] && declares_not "${SETTINGS}" PreToolUse; then
    pass "the interactive run compares the file with the root-held copy and prints the planted one as a block of its own"
else
    fail "the interactive run over a planted copy: ${out}"
fi

# Each entry type under a copy's name is found by lstat: a dangling link beside its file and a directory with no file
# are each one copy-untrusted row at exit 4, and a FIFO, which the subject-type reader refuses, a row typed file
# and an error row about it at exit 5. A planted .rpmnew whose file is gone is not offered a restore.
reset_root
cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
ln -s "${ROOT}/absent" "${SETTINGS}.20250101-1.shipped"
mkdir "${ROOT}/etc/codex/nolive.toml.rpmnew"
run_check
if [[ "${check_rc}" == 4 && "$(count_rows copy-untrusted)" == 2 && "$(count_rows rpmnew-orphan)" == 0 ]] \
        && grep -q $'\tcopy-untrusted\tlink\t' <<< "${out}" && grep -q $'\tcopy-untrusted\tdirectory\t' <<< "${out}"; then
    pass "a dangling link with its file and a directory without one are each a copy-untrusted row of its type, at exit 4"
else
    fail "a dangling link and a directory under copy names (exit ${check_rc}): ${out}"
fi
mkfifo "${ROOT}/etc/codex/pipe.toml.rpmnew"
run_check
if [[ "${check_rc}" == 5 ]] && grep -q $'\tcopy-untrusted\tfile\t\t\t'"${ROOT}/etc/codex/pipe.toml.rpmnew" <<< "${out}" \
        && has_finding MSG-Y3J5 "${ROOT}/etc/codex/pipe.toml.rpmnew" error \
            "$(row_detail error "${ROOT}/etc/codex/pipe.toml.rpmnew")" copy-type; then
    pass "a FIFO under a copy's name is a copy-untrusted row typed file and an error row about it, at exit 5"
else
    fail "a FIFO under a copy's name (exit ${check_rc}): ${out}"
fi
reset_root
printf 'OPERATORS=[]\n' > "${ROOT}/etc/ai-tools/gone.conf.rpmnew"; chown 65534 "${ROOT}/etc/ai-tools/gone.conf.rpmnew"
out="$(run_pu)"
if [[ "${out}" != *"sudo cp -p"* && "${out}" == *"gone.conf.rpmnew -- untrusted baseline copy"* \
      && "${out}" != *"a package copy without its file"* ]]; then
    pass "a planted .rpmnew whose file is gone takes no restore command"
else
    fail "a planted .rpmnew was offered a restore: ${out}"
fi

# The live file takes the test before any read: a link, a dangling one, another owner's file and a hardlinked one are
# each an error row at exit 5, with no finding from the file and no merge, and every copy beside it kept by a run
# that confirms its cleanup. An operator.conf beside its identical .rpmnew is the control that the cleanup ran: its copy
# is removed. A name with no entry is the orphan finding.
for variant in link dangling foreign hardlink; do
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
    mkdir -p "${ROOT}/usr/local/lib/ai-tools/typesafe"; : > "${ROOT}/usr/local/lib/ai-tools/typesafe/decide.mjs"
    jq 'del(.hooks.PreToolUse) | del(.permissions.ask)' "${SHIPPED_SETTINGS}" > "${TESTDIR}/live.json"
    case "${variant}" in
        link)     ln -s "${TESTDIR}/live.json" "${SETTINGS}" ;;
        dangling) ln -s "${ROOT}/absent" "${SETTINGS}" ;;
        foreign)  cp "${TESTDIR}/live.json" "${SETTINGS}"; chown 65534 "${SETTINGS}" ;;
        hardlink) cp "${TESTDIR}/live.json" "${SETTINGS}"; ln "${SETTINGS}" "${ROOT}/second-name" ;;
    esac
    cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
    before="$(stat -c '%i %s %Y' "${SETTINGS}.rpmnew")"
    run_check
    if [[ "${check_rc}" == 5 && "$(row_detail error "${SETTINGS}")" == *"file not read, merged or migrated. Baseline copies kept." ]] \
            && [[ "$(count_rows hook-missing)" == 0 && "$(count_rows rule-missing)" == 0 && "$(count_rows ask-missing)" == 0 \
                  && "$(count_rows rpmnew-orphan)" == 0 && "$(count_rows key-missing)" == 0 ]]; then
        pass "a live settings.json that is a ${variant} is an error row at exit 5, with no finding read from it"
    else
        fail "a live settings.json that is a ${variant} under --check (exit ${check_rc}): ${out}"
    fi
    run_pu_rc
    if [[ "${pu_rc}" == 5 && -f "${SETTINGS}.rpmnew" && "$(stat -c '%i %s %Y' "${SETTINGS}.rpmnew")" == "${before}" \
          && "${out}" != *"Merge these"* && "${out}" != *"spent       ${SETTINGS}.rpmnew"* \
          && ! -e "${CONF}.rpmnew" && "${out}" == *"• removed ${CONF}.rpmnew"* ]]; then
        assert_msg MSG-E8S4 "${out}" "the interactive run names a live settings.json that is a ${variant}"
        pass "the interactive run over a live ${variant} does not merge and keeps its copy, removes the spent control's, and exits 5"
    else
        fail "the interactive run over a live ${variant} (exit ${pu_rc}): ${out}"
    fi
done
# A managed file's shipped reference that is not root's alone is a package's file without baseline copies: its row
# and its line say that the keys were not compared and name the reinstall, and the interactive line has a code of its
# own. The live settings.json refused by the cases before this one is the control for the other wording.
mf_group /etc/acme/req.toml
ln "${ROOT}/usr/share/ai-tools/acme/req.toml" "${ROOT}/second-name"
reference="${ROOT}/usr/share/ai-tools/acme/req.toml"
run_check; check_status="${check_rc}"; check_out="${out}"; reference_detail="$(row_detail error "${reference}")"
if [[ "${check_status}" == 5 && "$(count_rows key-missing)" == 0 && "${check_out}" != *"Baseline copies"* \
      && "${reference_detail}" == *" -- 2 hard links -- file not read, keys not compared. Reinstall the agent's package." ]]; then
    pass "a refused shipped reference is an error row naming the reinstall and no baseline copy, at exit 5"
else
    fail "a refused shipped reference under --check (exit ${check_status}): ${check_out}"
fi
run_pu_rc
if [[ "${pu_rc}" == 5 && "${out}" == *"shipped reference ${reference}: ${reference_detail}"* && "${out}" != *"Baseline copies"* ]] \
        && ! grep -qxF MSG-E8S4 <<< "${out}"; then
    assert_msg MSG-G5E9 "${out}" "the interactive run names the refused reference under its own code"
    pass "the interactive line over a refused shipped reference says the same and does not name a live file"
else
    fail "the interactive run over a refused shipped reference (exit ${pu_rc}): ${out}"
fi
rm -f "${ROOT}/second-name"
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
run_check
if [[ "${check_rc}" == 4 ]] && has_finding MSG-K8D2 "${SETTINGS}.rpmnew" rpmnew-orphan "the file it belongs to is gone"; then
    pass "a live name with no entry leaves its accepted .rpmnew an orphan, at exit 4"
else
    fail "a missing live file (exit ${check_rc}): ${out}"
fi
note "a live file lstat cannot read for another reason" \
    "not exercised: root reads every name a fixture can hold, and a loop on the path also hides the copy beside it"

# An operator.conf that fails the test stops what depends on it: the provider names are not rewritten, OPERATORS
# is not read, and the enrolled operator's earlier registry is neither reported nor migrated.
reset_root
REG_DIR_J="${ROOT}${PROJECTS_HOME}/.config/ai-tools"
printf 'OPERATORS="%s"\nAI_TOOLS_AGENTS=[acme]\n' "${PROJECTS_USER}" > "${CONF}"; chmod 664 "${CONF}"
mkdir -p "${REG_DIR_J}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR_J}"; chmod 700 "${REG_DIR_J}"
printf '/srv/p\n' > "${REG_DIR_J}/allowed-projects"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR_J}/allowed-projects"; chmod 600 "${REG_DIR_J}/allowed-projects"
conf_before="$(md5sum < "${CONF}")"; reg_before_j="$(md5sum < "${REG_DIR_J}/allowed-projects")"
mkdir -p "${TESTDIR}/kinds-j/agents.d"; touch "${TESTDIR}/kinds-j/agents.d/acme.conf"
check_rc=0
out="$(setsid env AI_TOOLS_AGENTS_DIR="${TESTDIR}/kinds-j/agents.d" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" \
    system post-upgrade --check < /dev/null 2>&1)" || check_rc=$?
if [[ "${check_rc}" == 5 && "$(tail -n +2 <<< "${out}" | grep -c .)" == 1 \
      && "$(row_detail error "${CONF}")" == *"Baseline copies kept." ]]; then
    pass "a group-writable operator.conf is one error row, with no provider-name or registry row, at exit 5"
else
    fail "a group-writable operator.conf under --check (exit ${check_rc}): ${out}"
fi
pu_rc=0
out="$(setsid env AI_TOOLS_AGENTS_DIR="${TESTDIR}/kinds-j/agents.d" AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" \
    system post-upgrade < /dev/null 2>&1)" || pu_rc=$?
if [[ "${pu_rc}" == 5 && "$(grep -cxF MSG-E8S4 <<< "${out}")" == 1 && "$(md5sum < "${CONF}")" == "${conf_before}" \
      && "$(md5sum < "${REG_DIR_J}/allowed-projects")" == "${reg_before_j}" && ! -e "${REG_DIR_J}/project-registry" ]]; then
    pass "the interactive run names the file once, rewrites no name, migrates no registry, and exits 5"
else
    fail "a group-writable operator.conf, interactively (exit ${pu_rc}): ${out}"
fi
# The asset collector's agent resolver reads operator.conf's agent list, so a refused operator.conf holds the asset
# report back. The resolver reads the provider configuration and the manifests through its own hooks,
# AI_TOOLS_OPERATOR_CONF and AI_TOOLS_AGENTS_DIR, so the fixture points both at an operator.conf naming a fixture agent
# whose skills directory does not hold a link to a managed skill. The control comes first: with a one-link
# operator.conf, each run reports that agent's missing link, which shows the hooks reached the resolver.
assets_fixture() {
    reset_root
    mkdir -p "${TESTDIR}/f9/agents.d" "${ROOT}/opt/ai-tools/.acme/skills" \
        "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo" "${ROOT}/opt/ai-tools/skills/ai-tools-demo"
    printf 'npm_package=@acme/agent\nlauncher=acme\ndefault_enable=no\nconfig_dir=.acme\nskills_dir=skills\n' \
        > "${TESTDIR}/f9/agents.d/acme.conf"
    printf 'AI_TOOLS_AGENTS=[agent-acme]\n' > "${CONF}"
    printf -- '---\nname: ai-tools-demo\nx-ai-tools-managed: true\n---\n' \
        > "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo/SKILL.md"
    cp "${ROOT}/usr/share/ai-tools/skills/ai-tools-demo/SKILL.md" "${ROOT}/opt/ai-tools/skills/ai-tools-demo/SKILL.md"
}
run_assets() {   # run_assets [--check]: the helper with the resolver's hooks at the fixture; output in out, status in check_rc
    check_rc=0
    out="$(setsid env AI_TOOLS_OPERATOR_CONF="${CONF}" AI_TOOLS_AGENTS_DIR="${TESTDIR}/f9/agents.d" \
        AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade "$@" < /dev/null 2>&1)" || check_rc=$?
}
DEMO_LINK="${ROOT}/opt/ai-tools/.acme/skills/ai-tools-demo"
assets_fixture
run_assets --check
control_check="${out}"; control_check_rc="${check_rc}"
run_assets
if [[ "${control_check_rc}" == 4 && "${control_check}" == *$'\tasset-unlinked\tlink\t\t\t'"${DEMO_LINK}"$'\tacme: no link'* \
      && "${out}" == *"shared skills, subagents and orientation"* && "${out}" == *"acme: no link"* ]]; then
    pass "control: a one-link operator.conf naming the fixture agent reports its missing skill link in both runs"
else
    fail "control: the asset finding for the fixture agent (exit ${control_check_rc}): ${control_check} ${out}"
fi
assets_fixture
ln "${CONF}" "${ROOT}/etc/operator.conf.second-name"
run_assets --check
if [[ "${check_rc}" == 5 && "$(tail -n +2 <<< "${out}" | grep -c .)" == 1 && "$(count_rows asset-unlinked)" == 0 \
      && "$(row_detail error "${CONF}")" == *"2 hard links"* ]]; then
    pass "a two-link operator.conf is one error row under --check, with no asset row, at exit 5"
else
    fail "a two-link operator.conf under --check (exit ${check_rc}): ${out}"
fi
run_assets
if [[ "${check_rc}" == 5 && "${out}" != *"shared skills, subagents and orientation"* && "${out}" != *"acme: no link"* ]]; then
    assert_msg MSG-E8S4 "${out}" "the refused operator.conf is named"
    pass "a two-link operator.conf holds back the asset block in the interactive run, at exit 5"
else
    fail "a two-link operator.conf, interactively (exit ${check_rc}): ${out}"
fi

# The interactive fold: a failed change wins, then an incomplete reading, then a finding.
reset_root
printf 'OPERATORS=[]\n' > "${ROOT}/etc/ai-tools/gone.conf.rpmnew"
run_pu_rc
if [[ "${pu_rc}" == 4 && "${out}" == *"$(printf 'sudo cp -p -- %q %q' "${ROOT}/etc/ai-tools/gone.conf.rpmnew" "${ROOT}/etc/ai-tools/gone.conf")"* \
      && "${out}" == *"$(printf 'sudo rm -f -- %q' "${ROOT}/etc/ai-tools/gone.conf.rpmnew")"* \
      && "${out}" == *"Post-upgrade complete -- 1 warning"* ]]; then
    pass "a finding alone exits 4, and an orphan in a root-only directory takes its restore and its removal"
else
    fail "an orphan alone (exit ${pu_rc}): ${out}"
fi
printf 'a=1\n' > "${TESTDIR}/x.toml"; ln -s "${TESTDIR}/x.toml" "${ROOT}/etc/codex/x.toml"
printf 'a=2\n' > "${ROOT}/etc/codex/x.toml.rpmnew"
run_pu_rc
if [[ "${pu_rc}" == 5 && "${out}" == *"Post-upgrade assessment incomplete -- see the errors above; 1 warning"* ]]; then
    pass "an incomplete reading beside a finding exits 5, the closing line naming what is left"
else
    fail "an incomplete reading beside a finding (exit ${pu_rc}): ${out}"
fi
printf 'OPERATORS=[]\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
pu_sourced 'rm() { local a; for a in "$@"; do [[ "${a}" == *operator.conf.rpmnew ]] && return 1; done; command rm "$@"; }'
if [[ "${check_rc}" == 1 && -f "${CONF}.rpmnew" && "${out}" == *"Post-upgrade failed -- see the errors above"* ]]; then
    assert_msg MSG-X2A9 "${out}" "a removal that fails is named"
    pass "a failed removal beside an incomplete reading exits 1, the copy kept"
else
    fail "a failed removal beside an incomplete reading (exit ${check_rc}): ${out}"
fi
reset_root
printf '{\n' > "${SETTINGS}"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
run_pu_rc
if [[ "${pu_rc}" == 5 && -f "${SETTINGS}.rpmnew" ]]; then
    assert_msg MSG-Q4F6 "${out}" "a hook probe the merge refuses is named"
    pass "a hook probe the merge refuses exits 5"
else
    fail "a refused hook probe (exit ${pu_rc}): ${out}"
fi
reset_root
jq 'del(.hooks.PreToolUse)' "${SHIPPED_SETTINGS}" > "${SETTINGS}"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
pu_sourced "mv() { [[ \"\${*: -1}\" == $(printf '%q' "${SETTINGS}") ]] && return 1; command mv \"\$@\"; }"
if [[ "${check_rc}" == 1 ]] && declares_not "${SETTINGS}" PreToolUse; then
    assert_msg MSG-X9F8 "${out}" "a confirmed merge that fails is named"
    pass "a confirmed merge that fails exits 1, the file unchanged"
else
    fail "a failed confirmed merge (exit ${check_rc}): ${out}"
fi

# The removal matrix: a command only where no account but the one it runs as can swap the name, every path %q-quoted
# after `--`; a review otherwise, worded for a name another account can replace.
reset_root
chmod 1777 "${ROOT}/opt/ai-tools/.claude"
SB_FILE="${ROOT}/opt/ai-tools/.claude/my settings.json.20250101-1.shipped"
SB_LINK="${ROOT}/opt/ai-tools/.claude/linked.json.20250101-1.shipped"
printf 'x\n' > "${SB_FILE}"; chown "${SANDBOX_USER}" "${SB_FILE}"
ln -s /etc/passwd "${SB_LINK}"; chown -h "${SANDBOX_USER}" "${SB_LINK}"
OTHER_STICKY="${ROOT}/opt/ai-tools/.claude/other.json.20250101-1.shipped"
printf 'x\n' > "${OTHER_STICKY}"; chown 65534 "${OTHER_STICKY}"
OTHER_ROOT_DIR="${ROOT}/etc/ai-tools/other.conf.20250101-1.shipped"
printf 'x\n' > "${OTHER_ROOT_DIR}"; chown 65534 "${OTHER_ROOT_DIR}"
# A root-held .retired directory takes the recursive removal under a sticky `retired` another account writes,
# and another account's takes the review naming its type and owner, since the sticky bit leaves its name that account's.
RETIRED="${ROOT}/opt/ai-tools/retired"; FOREIGN_RETIRED="${RETIRED}/ai-tools-foreign.20250101-1.retired"
mkdir -p "${RETIRED}/ai-tools-old.20250101-1.retired" "${FOREIGN_RETIRED}"; chmod 1777 "${RETIRED}"
chown 65534 "${FOREIGN_RETIRED}"
out="$(run_pu)"
if [[ "${out}" == *"$(printf 'sudo -u %s rm -f -- %q' "${SANDBOX_USER}" "${SB_FILE}")"* \
      && "${out}" == *"$(printf 'sudo -u %s rm -f -- %q' "${SANDBOX_USER}" "${SB_LINK}")"* ]]; then
    pass "the sandbox account's file and link in a root-held sticky directory take its own removal, the path %q-quoted"
else
    fail "the sandbox account's entries in a sticky directory: ${out}"
fi
foreign_retired_block="$(grep -A2 -F "${FOREIGN_RETIRED}" <<< "${out}" || true)"
if [[ "${out}" == *"$(printf 'sudo rm -rf -- %q' "${RETIRED}/ai-tools-old.20250101-1.retired")"* \
      && "${out}" != *"$(printf 'sudo rm -rf -- %q' "${FOREIGN_RETIRED}")"* \
      && "${foreign_retired_block}" == *"directory, owner $(stat -c %U:%G "${FOREIGN_RETIRED}")"* \
      && "${foreign_retired_block}" == *"Review this entry by hand. Another account can replace its name"* ]]; then
    pass "root's .retired directory under a sticky retired takes sudo rm -rf --, and another account's takes the review with its type and owner"
else
    fail "the retired asset directories: ${out}"
fi
sticky_block="$(grep -A3 -F "other.json.20250101-1.shipped -- untrusted" <<< "${out}" || true)"
root_dir_block="$(grep -A3 -F "other.conf.20250101-1.shipped -- untrusted" <<< "${out}" || true)"
if [[ "${sticky_block}" == *"Review this entry by hand. Another account can replace its name"* \
      && "${root_dir_block}" == *"Review this entry by hand. Its owner, $(stat -c %U "${OTHER_ROOT_DIR}"), prevents a safe removal command."* ]]; then
    pass "another account's entry is a review naming the reason: a name it can replace, or its owner"
else
    fail "the review of another account's entries: ${out}"
fi
# The earlier-copies list: a .shipped whose name the copy grammar refuses is not listed, a retired directory's copy-kept
# row reads `directory`, and another account's .bak under a root-only parent takes the review naming its type and owner.
reset_root
BAD_NAME="${CONF}.20240101-not-a-number.shipped"; printf 'x\n' > "${BAD_NAME}"
RETIRED_DIR="${ROOT}/opt/ai-tools/retired/ai-tools-gone.20250101-1.retired"; mkdir -p "${RETIRED_DIR}"
FOREIGN_BAK="${ROOT}/etc/ai-tools/x.conf.20240101.bak"; printf 'x\n' > "${FOREIGN_BAK}"; chown 65534 "${FOREIGN_BAK}"
run_check --all
if ! has_row copy-kept "${BAD_NAME}" && has_row copy-kept "${RETIRED_DIR}" \
        && grep -q $'\tcopy-kept\tdirectory\t\t\t'"${RETIRED_DIR}"$'\t' <<< "${out}" && has_row copy-kept "${FOREIGN_BAK}"; then
    pass "a .shipped outside the copy grammar takes no copy-kept row, and a retired directory's row reads directory"
else
    fail "the copy-kept rows of the earlier copies: ${out}"
fi
out="$(run_pu)"
foreign_bak_block="$(grep -A2 -F "${FOREIGN_BAK}" <<< "${out}" || true)"
if [[ "${out}" != *"${BAD_NAME}"* \
      && "${foreign_bak_block}" == *"regular file, owner $(stat -c %U:%G "${FOREIGN_BAK}")"* \
      && "${foreign_bak_block}" == *"Review this entry by hand. Its owner, $(stat -c %U "${FOREIGN_BAK}"), prevents a safe removal command."* \
      && "${out}" != *"sudo rm -f -- ${FOREIGN_BAK}"* ]]; then
    pass "the listing leaves out the name outside the grammar, and reviews another account's .bak naming its type and owner"
else
    fail "the earlier-copies listing: ${out}"
fi
# The write matrix: a missing name in a sticky directory another account writes does not take a restore command,
# and a .rpmnew the key-gaps merge would recreate over an entry that fails the test does not take a copy command.
reset_root
chmod 1777 "${ROOT}/etc/codex"
printf 'a=1\n' > "${ROOT}/etc/codex/y.toml.rpmnew"
out="$(run_pu)"
if [[ "${out}" != *"sudo cp -p -- $(printf '%q' "${ROOT}/etc/codex/y.toml.rpmnew")"* \
      && "${out}" == *"another account can create"* ]]; then
    pass "a restore into a sticky directory another account writes is a review, not a command"
else
    fail "an orphan in a sticky directory: ${out}"
fi

# A name holding a line feed and one holding a `|` are one path in each row and command.
reset_root
NL_COPY="${ROOT}/etc/ai-tools/$(printf 'c\nd').conf.rpmnew"; BAR_COPY="${ROOT}/etc/ai-tools/a|b.conf.rpmnew"
printf 'OPERATORS=[]\n' > "${NL_COPY}"; printf 'OPERATORS=[]\n' > "${BAR_COPY}"
# wire_field <value>: <value> as the record stream encodes a field, read through the records library the helper reads.
# shellcheck disable=SC2016  # the body is the inner shell's
wire_field() { bash -c 'source "$1"; ai_tools_records_tsv__encode_field field "$2"; printf "%s" "${field}"' _ \
    "${RECORDS_BASE_LIB%/*}/records-tsv.lib.sh" "$1"; }
run_check
if [[ "${check_rc}" == 4 && "$(count_rows rpmnew-orphan)" == 2 ]] \
        && has_finding MSG-K8D2 "${BAR_COPY}" rpmnew-orphan "the file it belongs to is gone" \
        && has_finding MSG-K8D2 "$(wire_field "${NL_COPY}")" rpmnew-orphan "the file it belongs to is gone"; then
    pass "a name holding a line feed and one holding a | are one row each, the line feed's subject whole on the wire"
else
    fail "names holding a line feed and a | under --check (exit ${check_rc}): ${out}"
fi
out="$(run_pu)"
if [[ "${out}" == *"$(printf 'sudo rm -f -- %q' "${NL_COPY}")"* && "${out}" == *"$(printf 'sudo rm -f -- %q' "${BAR_COPY}")"* ]]; then
    pass "each is one %q-quoted path in its command"
else
    fail "names holding a line feed and a | in the commands: $(printf '%q' "${out}")"
fi
# The clock's paths stay whole: a live file whose name holds a line feed, beside an accepted copy dated after the clock,
# is the error row's subject whole, and the interactive block names it through the sanitizer.
reset_root
NL_LIVE="${ROOT}/etc/ai-tools/$(printf 'c\nd').conf"
printf 'A=1\n' > "${NL_LIVE}"; printf 'A=1\n#B=2\n' > "${NL_LIVE}.rpmnew"; touch -d '+2 days' "${NL_LIVE}.rpmnew"
run_check
if [[ "${check_rc}" == 5 ]] && has_row error "$(wire_field "${NL_LIVE}.rpmnew")" \
        && ! has_row error "${ROOT}/etc/ai-tools/c"; then
    pass "a copy dated after the clock whose name holds a line feed is the error row's subject whole"
else
    fail "a future-dated copy whose name holds a line feed under --check (exit ${check_rc}): $(printf '%q' "${out}")"
fi
# shellcheck disable=SC2016  # the body is the inner shell's
nl_sanitized="$(bash -c 'source "$1"; ai_tools_log__sanitize "$2"' _ "${RECORDS_BASE_LIB%/*}/log.lib.sh" "${NL_LIVE}.rpmnew")"
run_pu_rc
if [[ "${pu_rc}" == 5 && "${out}" == *"  ${nl_sanitized}"* ]]; then
    assert_msg MSG-S5S2 "${out}" "the clock that is behind is named"
    pass "the interactive run names that copy whole, through the sanitizer"
else
    fail "a future-dated copy whose name holds a line feed, interactively (exit ${pu_rc}): $(printf '%q' "${out}")"
fi

# A hook declaration the file holds otherwise is hook-differs, one row per event and command, and the copy is kept.
reset_root
jq '.hooks.PostToolUse[0].hooks[0].timeout = 600' "${SHIPPED_SETTINGS}" > "${SETTINGS}.rpmnew"
HANDBACK_CMD="$(jq -r '.hooks.PostToolUse[0].hooks[0].command' "${SHIPPED_SETTINGS}")"
for variant in timeout matcher; do
    if [[ "${variant}" == timeout ]]; then cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
    else jq '.hooks.PostToolUse[0].matcher = "Write"' "${SETTINGS}.rpmnew" > "${SETTINGS}"; fi
    run_check
    if [[ "${check_rc}" == 4 && "$(count_rows hook-differs)" == 1 \
          && "$(row_detail hook-differs "${SETTINGS}")" == *"differing attributes: ${variant}" ]]; then
        pass "a hook differing in its ${variant} is one hook-differs row naming the attribute, at exit 4"
    else
        fail "a hook differing in its ${variant} (exit ${check_rc}): ${out}"
    fi
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"; cp "${SETTINGS}.rpmnew" "${TESTDIR}/pre.rpmnew"
    run_pu_rc
    if [[ "${pu_rc}" == 4 && "${out}" == *"Shipped hook declarations that differ from this file."* \
          && ! -e "${CONF}.rpmnew" ]] && cmp -s "${SETTINGS}.rpmnew" "${TESTDIR}/pre.rpmnew"; then
        pass "a copy whose hook differs in its ${variant} is kept as it was by a run that removes a spent control's copy"
    else
        fail "the copy of a hook differing in its ${variant} was not kept: ${out}"
    fi
done
jq --arg c "${HANDBACK_CMD}" '.hooks.PostToolUse += [{"matcher": "Write|Edit|Notebook", "hooks": [{"type": "command", "command": $c, "timeout": 5}]}]' \
    "${SETTINGS}.rpmnew" > "${TESTDIR}/two.json" && mv "${TESTDIR}/two.json" "${SETTINGS}.rpmnew"
jq '.hooks.PostToolUse[0].hooks[0].timeout = 31' "${SHIPPED_SETTINGS}" > "${SETTINGS}"
run_check
if [[ "$(count_rows hook-differs)" == 1 && "$(row_detail hook-differs "${SETTINGS}")" == *'"Write|Edit" -- differing attributes: timeout; shipped matcher "Write|Edit|Notebook"'* ]] \
        && record_ids_unique; then
    pass "a command the copy declares under two matchers, each differing, is one row, and no two rows share a record id"
else
    fail "two differing declarations of one command: ${out}"
fi
jq --arg c "${HANDBACK_CMD}" '.hooks.PostToolUse = [.hooks.PostToolUse[] | if .matcher == "Bash" then (.hooks[] as $h | .hooks = [$h]) else . end]
    | .hooks.PostToolUse += [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/host-own-hook"}]}]' \
    "${SHIPPED_SETTINGS}" > "${SETTINGS}"
cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
run_check
if [[ "${check_rc}" == 0 && -z "${out}" ]]; then
    pass "the same declarations grouped another way, and a host hook the copy does not carry, write no row, at exit 0"
else
    fail "a regrouped file or a host hook was reported (exit ${check_rc}): ${out}"
fi
# A hook finding's event and command are two values, and each finding is one row per event and command. hook_file
# <command>...: a settings object declaring each command under the PostToolUse matcher X.
hook_file() {
    jq -n '{hooks: {PostToolUse: [{matcher: "X", hooks: [$ARGS.positional[] | {type: "command", command: .}]}]}}' \
        --args "$@"
}
reset_root
hook_file $'example\tfirst' $'example\tsecond' > "${SETTINGS}"
jq '.hooks.PostToolUse[0].hooks[] |= . + {timeout: 5}' "${SETTINGS}" > "${SETTINGS}.rpmnew"
run_check
if [[ "$(count_rows hook-differs)" == 2 ]] && record_ids_unique \
        && has_row hook-differs "${SETTINGS}" && grep -qF 'example\tsecond' <<< "${out}"; then
    pass "two commands that differ after a tab are two hook-differs rows with two record ids"
else
    fail "two commands differing after a tab: ${out}"
fi
printf '{}\n' > "${SETTINGS}"
jq -n '{hooks: {PostToolUse: [{matcher: "X", hooks: [{type: "command", command: "example"}]},
                              {matcher: "Y", hooks: [{type: "command", command: "example"}]}]}}' > "${SETTINGS}.rpmnew"
run_check
if [[ "$(count_rows hook-missing)" == 1 ]] && record_ids_unique; then
    pass "a command the copy declares under two matchers, in a file without hooks, is one hook-missing row"
else
    fail "one command under two matchers in a file without hooks: ${out}"
fi
hook_file example example example > "${SETTINGS}"; hook_file example > "${SETTINGS}.rpmnew"
run_check
if [[ "$(count_rows hook-repeated)" == 1 && "$(row_detail hook-repeated "${SETTINGS}")" == "PostToolUse: example -- 2 repeats" ]] \
        && record_ids_unique; then
    pass "a command declared three times under one matcher is one hook-repeated row whose detail counts two repeats"
else
    fail "a command declared three times: ${out}"
fi

# A spent copy takes the copies it supersedes with it, the newest last; a second run then has no older baseline
# to report, and a removal that fails keeps the newest as the reference.
mixed_history() {
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"
    printf '#OPERATORS=[]\n#OLD_OPTION=1\n' > "${CONF}.20250101-1.shipped"; touch -d 2025-01-01 "${CONF}.20250101-1.shipped"
    printf '#OPERATORS=[]\n#OLD_OPTION=2\n' > "${CONF}.rpmnew"; touch -d 2025-02-01 "${CONF}.rpmnew"
    printf '#OPERATORS=[]\n' > "${CONF}.20250301-1.shipped"; touch -d 2025-03-01 "${CONF}.20250301-1.shipped"
}
mixed_history
out="$(run_pu)"
removal_log="$(grep -F '• removed ' <<< "${out}" || true)"
if [[ "${out}" == *"superseded  ${CONF}.20250101-1.shipped"* && "${out}" == *"superseded  ${CONF}.rpmnew"* \
      && "${out}" == *"spent       ${CONF}.20250301-1.shipped"* && ! -e "${CONF}.rpmnew" \
      && ! -e "${CONF}.20250101-1.shipped" && ! -e "${CONF}.20250301-1.shipped" \
      && "${removal_log}" == *"removed ${CONF}.20250101-1.shipped"*$'\n'*"removed ${CONF}.rpmnew"*$'\n'*"removed ${CONF}.20250301-1.shipped"* ]]; then
    pass "a mixed .rpmnew and .shipped history is removed by a confirmed cleanup, oldest first and the spent newest last"
else
    fail "the mixed history's cleanup: ${out}"
fi
run_check --all
if [[ "${check_rc}" == 0 && -z "${out}" ]]; then
    pass "a second run does not report an older baseline"
else
    fail "a second run after the cleanup (exit ${check_rc}): ${out}"
fi
mixed_history
pu_sourced 'rm() { local a; for a in "$@"; do [[ "${a}" == *operator.conf.20250101-1.shipped ]] && return 1; done; command rm "$@"; }'
if [[ "${check_rc}" == 1 && -f "${CONF}.20250101-1.shipped" && -f "${CONF}.rpmnew" && -f "${CONF}.20250301-1.shipped" ]] \
        && [[ "$(bash -c 'source "$1"; ai_tools_conf__find_latest_copy "$2"' _ /usr/local/lib/ai-tools/conf.lib.sh "${CONF}")" == "${CONF}.20250301-1.shipped" ]]; then
    pass "an older copy whose removal fails keeps every newer one, the newest staying the reference"
else
    fail "a failed removal of an older copy (exit ${check_rc}): ${out}"
fi
# An install of baseline A, a package upgrade to B and a second install of A, each install placed by ensure_reference:
# the second install does not reuse the first install's copy and writes a copy of its own, which is the reference,
# and its cleanup removes B, the first A and itself.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"; printf '#OPERATORS=[]\n' > "${TESTDIR}/baseline-a.conf"
place_a() { bash -c 'source "$1"; ai_tools_conf__ensure_reference "$2" "$3"' _ /usr/local/lib/ai-tools/conf.lib.sh \
    "${CONF}" "${TESTDIR}/baseline-a.conf"; }
first_a="$(place_a)" || first_a=""
[[ -n "${first_a}" ]] && touch -d 2025-01-01 "${first_a}"
printf '#OPERATORS=[]\n#NEW_OPTION=b\n' > "${CONF}.rpmnew"; touch -d 2025-02-01 "${CONF}.rpmnew"
second_a="$(place_a)" || second_a=""
latest="$(bash -c 'source "$1"; ai_tools_conf__find_latest_copy "$2"' _ /usr/local/lib/ai-tools/conf.lib.sh "${CONF}")" \
    || latest=""
if [[ -n "${first_a}" && -n "${second_a}" && "${second_a}" != "${first_a}" && "${latest}" == "${second_a}" ]]; then
    pass "the second install of A writes a copy of its own, which is the reference"
else
    fail "install A, package B, install A: first '${first_a}', second '${second_a}', newest '${latest}'"
fi
out="$(run_pu)"
if [[ "${out}" == *"spent       ${second_a}"* && "${out}" == *"superseded  ${CONF}.rpmnew"* \
      && "${out}" == *"superseded  ${first_a}"* && ! -e "${CONF}.rpmnew" && ! -e "${first_a}" && ! -e "${second_a}" ]]; then
    pass "its cleanup removes the package copy, the first install's copy and the reference"
else
    fail "the cleanup after install A, package B, install A: ${out}"
fi
# After a placement that did not become the newest, which ensure_reference removes, a run over the file that matches B
# lists the package copy alone.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"; printf '#OPERATORS=[]\n' > "${CONF}.rpmnew"
printf '#OPERATORS=[]\n#OLD=1\n' > "${TESTDIR}/baseline-a.conf"
# The package copy's path is taken outside the stubs, as conf.sh's tie does, so each stub touches the copy
# to the .rpmnew's time whatever its own arguments are, and each re-stamp is recorded.
placement_status=0
# shellcheck disable=SC2016  # the body is the inner shell's
placement_out="$(bash -c 'source "$1"; package_copy="$2.rpmnew"; restamp_log="$4"
    ai_tools_conf__match_permissions() { touch -d "@$(stat -c %Y "${package_copy}")" -- "$1"; }
    _ai_tools_conf__restamp_copy() { printf "%s\n" "$1" >> "${restamp_log}"; touch -d "@$(stat -c %Y "${package_copy}")" -- "$1"; }
    ai_tools_conf__ensure_reference "$2" "$3"' _ /usr/local/lib/ai-tools/conf.lib.sh "${CONF}" "${TESTDIR}/baseline-a.conf" \
    "${TESTDIR}/restamp.log" 2>&1)" || placement_status=$?
shopt -s nullglob; placed=("${CONF}".*.shipped); shopt -u nullglob
if [[ "${placement_status}" == 1 && -z "${placement_out}" && ${#placed[@]} == 0 \
      && "$(grep -c . "${TESTDIR}/restamp.log" 2>/dev/null)" == 3 ]]; then
    pass "a placement held tied through every re-stamp fails without output and leaves no dated copy"
else
    fail "the held placement: status ${placement_status}, output '${placement_out}', ${#placed[@]} left, re-stamps $(grep -c . "${TESTDIR}/restamp.log" 2>/dev/null)"
fi
rm -f "${TESTDIR}/restamp.log"
out="$(run_pu)"
if [[ "${out}" == *"spent       ${CONF}.rpmnew"* && "${out}" != *".shipped"* ]]; then
    pass "a placement that failed leaves no copy for a later run to list or remove"
else
    fail "a failed placement left a copy: ${out}"
fi

# The question through a terminal: No keeps each copy and prints one && list per file, the newest last; a copy
# that arrives while the question waits, then Yes, keeps every copy of that file at exit 1.
if ! command -v script >/dev/null 2>&1; then
    skip "the removal question through a terminal" "not exercised: script(1) is not installed"
else
    mixed_history
    q_out="$(printf 'n\n' | script -qec "env AI_TOOLS_POSTUPGRADE_ROOT=$(printf '%q' "${ROOT}") AI_TOOLS_MSG_PLAIN=1 ${HELPER} system post-upgrade" /dev/null 2>&1 | tr -d '\r')" || true
    kept_list="$(grep -A3 -F "kept -- remove them with:" <<< "${q_out}" || true)"
    if [[ -f "${CONF}.rpmnew" && -f "${CONF}.20250101-1.shipped" && -f "${CONF}.20250301-1.shipped" \
          && "${kept_list//$'\n'/|}" == *"sudo rm -f -- ${CONF}.20250101-1.shipped &&|      sudo rm -f -- ${CONF}.rpmnew &&|      sudo rm -f -- ${CONF}.20250301-1.shipped"* ]]; then
        pass "No keeps each copy and prints one && list, the newest last"
    else
        fail "the question answered No: ${q_out}"
    fi
    # The arrival is made once the prompt is on the terminal, so it lands while the question waits, and every file is
    # compared with its content before the run.
    mixed_history
    ARRIVAL="${CONF}.$(date +%Y%m%d)-9.shipped"; q_log="${TESTDIR}/question.log"; : > "${q_log}"
    for history_file in "${CONF}.20250101-1.shipped" "${CONF}.rpmnew" "${CONF}.20250301-1.shipped"; do
        cp -p "${history_file}" "${history_file}.before"
    done
    { for (( wait_ticks = 0; wait_ticks < 150; wait_ticks++ )); do
          grep -qF 'Remove these copies?' "${q_log}" && break; sleep 0.2
      done
      printf 'OPERATORS="root"\n' > "${TESTDIR}/arrival.tmp"; mv "${TESTDIR}/arrival.tmp" "${ARRIVAL}"
      cp -p "${ARRIVAL}" "${TESTDIR}/arrival.before"; printf 'y\n'; } \
        | script -qec "env AI_TOOLS_POSTUPGRADE_ROOT=$(printf '%q' "${ROOT}") AI_TOOLS_MSG_PLAIN=1 ${HELPER} system post-upgrade; echo exit=\$?" /dev/null \
            > "${q_log}" 2>&1 || true
    q_out="$(tr -d '\r' < "${q_log}")"
    unchanged=1
    for history_file in "${CONF}.20250101-1.shipped" "${CONF}.rpmnew" "${CONF}.20250301-1.shipped"; do
        cmp -s "${history_file}" "${history_file}.before" || unchanged=0
        rm -f "${history_file}.before"
    done
    cmp -s "${ARRIVAL}" "${TESTDIR}/arrival.before" || unchanged=0
    if [[ "${q_out}" == *"exit=1"* && "${q_out}" == *"Remove these copies?"* && "${unchanged}" == 1 ]]; then
        assert_msg MSG-G4R6 "${q_out}" "a copy that arrived while the question waited is named"
        pass "a copy that arrives while the question waits, then Yes, keeps every copy of that file at exit 1"
    else
        fail "a copy arriving during the question: ${q_out}"
    fi
fi

# The removal reads again before each unlink. Each case changes the copies while the question waits,
# through an ai_tools_msg__confirm defined after the helper loads (pu_sourced), so the change lands between the question
# and the removal on every run. spent_pair: an operator.conf whose .rpmnew is byte-identical to it, spent, and an older
# accepted .shipped it supersedes, at a modification time with a fraction.
spent_pair() {
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
    printf 'B=b\n' > "${CONF}.20240101-1.shipped"; touch -d '@1700000000.1' "${CONF}.20240101-1.shipped"
}
q_conf="$(printf '%q' "${CONF}")"
# An older copy rewritten in place at one size within one second: its whole-second time and size are as listed, its
# full-resolution times are not, so both copies are kept.
spent_pair
pu_sourced "ai_tools_msg__confirm() { printf 'B=c\n' > ${q_conf}.20240101-1.shipped; touch -d '@1700000000.8' ${q_conf}.20240101-1.shipped; return 0; }"
if [[ "${check_rc}" == 1 && -f "${CONF}.rpmnew" && "$(cat "${CONF}.20240101-1.shipped")" == B=c ]]; then
    assert_msg MSG-G4R6 "${out}" "a copy rewritten within one second at one size is named"
    pass "an older copy rewritten in place at one size within one second keeps both copies at exit 1"
else
    fail "an older copy rewritten in place within one second (exit ${check_rc}): ${out}"
fi
# A copy that arrives during the evidence comparison: the order read after the comparison holds it, so every copy is
# kept and the newest stays the reference.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"; cp "${CONF}" "${CONF}.rpmnew"
pu_sourced "eval \"real_\$(declare -f _ai_tools_admin__evaluate_baseline_copy)\"
    _ai_tools_admin__evaluate_baseline_copy() { printf 'OLD=1\n' > ${q_conf}.20200101-1.shipped; touch -d 2020-01-01 ${q_conf}.20200101-1.shipped; real__ai_tools_admin__evaluate_baseline_copy \"\$@\"; }"
latest="$(bash -c 'source "$1"; ai_tools_conf__find_latest_copy "$2"' _ /usr/local/lib/ai-tools/conf.lib.sh "${CONF}")" || latest=""
if [[ "${check_rc}" == 1 && -f "${CONF}.rpmnew" && -f "${CONF}.20200101-1.shipped" && "${latest}" == "${CONF}.rpmnew" ]]; then
    assert_msg MSG-G4R6 "${out}" "a copy that arrived during the comparison is named"
    pass "a copy that arrives during the evidence comparison keeps every copy at exit 1, the newest still the reference"
else
    fail "a copy arriving during the evidence comparison (exit ${check_rc}, newest ${latest}): ${out}"
fi
# A copy that changes after the first removal: the run stops, the remaining copy stays, and the removed one is named.
spent_pair
pu_sourced "rm() { command rm \"\$@\"; local a; for a in \"\$@\"; do [[ \"\${a}\" == ${q_conf}.20240101-1.shipped ]] && printf 'X\n' >> ${q_conf}.rpmnew; done; return 0; }"
removed_block="$(grep -A3 -F 'Already removed:' <<< "${out}" || true)"
if [[ "${check_rc}" == 1 && ! -e "${CONF}.20240101-1.shipped" && -f "${CONF}.rpmnew" \
      && "${removed_block}" == *"${CONF}.20240101-1.shipped"* && "${out}" == *"The remaining copies were kept."* ]]; then
    assert_msg MSG-B2K5 "${out}" "a removal stopped part-way is named"
    pass "a copy that changes after the first removal stops the file, keeps the rest and names the removed copy, at exit 1"
else
    fail "a copy changing after the first removal (exit ${check_rc}): ${out}"
fi
# The newest copy replaced while the question waits by an entry the copy test refuses: the run does not read that entry,
# which a cmp recording each path it is given after the question shows, and keeps every copy.
spent_pair
pu_sourced "ai_tools_msg__confirm() { mv ${q_conf}.rpmnew ${q_conf}.moved; cp ${q_conf}.moved ${q_conf}.rpmnew; chmod 664 ${q_conf}.rpmnew; ANSWERED=1; return 0; }
    cmp() { [[ -z \"\${ANSWERED-}\" ]] || printf '%s\n' \"\$@\" >> $(printf '%q' "${TESTDIR}/cmp.log"); command cmp \"\$@\"; }"
if [[ "${check_rc}" == 1 && -f "${CONF}.rpmnew" && -f "${CONF}.20240101-1.shipped" ]] \
        && ! grep -qxF "${CONF}.rpmnew" "${TESTDIR}/cmp.log" 2>/dev/null; then
    assert_msg MSG-G4R6 "${out}" "a newest copy the test refuses after the question is named"
    pass "a newest copy replaced by an entry the copy test refuses is not read, and every copy is kept at exit 1"
else
    fail "a newest copy replaced while the question waited (exit ${check_rc}, cmp read: $(cat "${TESTDIR}/cmp.log" 2>/dev/null)): ${out}"
fi
rm -f "${TESTDIR}/cmp.log"
# An older accepted copy that arrives while the question waits, then No: that file does not take a removal and is named,
# and a file whose copies did not change keeps its list.
spent_pair
OTHER_CONF="${ROOT}/etc/ai-tools/other.conf"; printf 'A=1\n' > "${OTHER_CONF}"; cp "${OTHER_CONF}" "${OTHER_CONF}.rpmnew"
pu_sourced "ai_tools_msg__confirm() { printf 'OLD=1\n' > ${q_conf}.20200101-1.shipped; touch -d 2020-01-01 ${q_conf}.20200101-1.shipped; return 1; }"
if [[ "${check_rc}" == 4 && -f "${CONF}.rpmnew" && "${out}" != *"sudo rm -f -- ${CONF}.rpmnew"* \
      && "${out}" == *"sudo rm -f -- ${OTHER_CONF}.rpmnew"* && -f "${OTHER_CONF}.rpmnew" ]]; then
    assert_msg MSG-G7P9 "${out}" "a file whose copies changed while the question waited is named"
    pass "after No, a file whose copies changed takes no removal and is named, and an unchanged file keeps its list"
else
    fail "a copy arriving before a No (exit ${check_rc}): ${out}"
fi

# The live file is held to the verdict's reading as its copies are: rewritten after the first removal, the removal stops
# with the newest copy kept; rewritten while the question waits, a Yes keeps every copy and a No does not print
# a removal. The unchanged file is the control, its copies removed on Yes and listed on No.
q_rewrite="printf 'OPERATORS=\"op\"\n' > ${q_conf}"
spent_pair
pu_sourced "rm() { command rm \"\$@\"; local a; for a in \"\$@\"; do [[ \"\${a}\" == ${q_conf}.20240101-1.shipped ]] && ${q_rewrite}; done; return 0; }"
if [[ "${check_rc}" == 1 && ! -e "${CONF}.20240101-1.shipped" && -f "${CONF}.rpmnew" \
      && "$(grep -A1 -F 'Already removed:' <<< "${out}" || true)" == *"${CONF}.20240101-1.shipped"* ]]; then
    assert_msg MSG-B2K5 "${out}" "a live file rewritten after the first removal stops the removal"
    pass "a live file rewritten after the first removal keeps the newest copy and names the removed one, at exit 1"
else
    fail "a live file rewritten after the first removal (exit ${check_rc}): ${out}"
fi
spent_pair
pu_sourced "ai_tools_msg__confirm() { ${q_rewrite}; return 0; }"
if [[ "${check_rc}" == 1 && -f "${CONF}.rpmnew" && -f "${CONF}.20240101-1.shipped" && "${out}" != *"• removed"* ]]; then
    assert_msg MSG-G4R6 "${out}" "a live file rewritten while the question waits, then Yes, is named"
    pass "a live file rewritten while the question waits, then Yes, keeps every copy at exit 1"
else
    fail "a live file rewritten before a Yes (exit ${check_rc}): ${out}"
fi
spent_pair
pu_sourced "ai_tools_msg__confirm() { ${q_rewrite}; return 1; }"
if [[ "${check_rc}" == 4 && -f "${CONF}.rpmnew" && "${out}" != *"sudo rm -f -- ${CONF}"* ]]; then
    assert_msg MSG-G7P9 "${out}" "a live file rewritten while the question waits, then No, is named"
    pass "a live file rewritten while the question waits, then No, takes no removal"
else
    fail "a live file rewritten before a No (exit ${check_rc}): ${out}"
fi
spent_pair
pu_sourced 'ai_tools_msg__confirm() { return 1; }'
if [[ "${check_rc}" == 4 && "${out}" == *"sudo rm -f -- ${CONF}.20240101-1.shipped &&"* \
      && "${out}" == *"sudo rm -f -- ${CONF}.rpmnew"* && -f "${CONF}.rpmnew" ]]; then
    pass "control: a No over an unchanged file prints its removals"
else
    fail "control: a No over an unchanged file (exit ${check_rc}): ${out}"
fi
spent_pair
run_pu_rc
if [[ "${pu_rc}" == 0 && ! -e "${CONF}.rpmnew" && ! -e "${CONF}.20240101-1.shipped" ]]; then
    pass "control: a Yes over an unchanged file removes both copies at exit 0"
else
    fail "control: a Yes over an unchanged file (exit ${pu_rc}): ${out}"
fi

# A file the run did not compare is not assessed, so its copies take no removal and a merge copy rendered from one
# stays: every file, where the clock is behind a path, and a live file the test refuses. Each run carries an unrelated
# entry whose cleanup shows the cleanup ran -- a .bak listed with its removal under the clock, a spent pair removed
# beside the two-link file -- and the same copy dated in the past is the control: compared, its removal printed, its
# merge copy placed.
KV_FILE="${ROOT}/etc/ai-tools/x.conf"
OTHER_CONF="${ROOT}/etc/ai-tools/other.conf"
kv_group() {   # kv_group <copy-date>: x.conf and one .shipped copy, dated <copy-date>, that documents an option it lacks
    reset_root
    printf 'A=1\n' > "${KV_FILE}"
    KV_COPY="${KV_FILE}.$(date -d "$1" +%Y%m%d)-1.shipped"
    printf 'A=1\n#NEW_OPTION=1\n' > "${KV_COPY}"; touch -d "$1" "${KV_COPY}"
    printf 'stale\n' > "${KV_COPY}-merge"; chmod 600 "${KV_COPY}-merge"
}
kv_group tomorrow
printf 'x\n' > "${OTHER_CONF}.20240101.bak"
run_pu_rc
if [[ "${pu_rc}" == 5 && -f "${KV_COPY}" && "$(cat "${KV_COPY}-merge")" == stale && "${out}" != *"sudo rm -f -- ${KV_COPY}"* \
      && "$(grep -A1 -xF "  ${KV_COPY}" <<< "${out}" || true)" == *"copies kept -- the file was not compared, so removal may be unsafe" \
      && "${out}" == *"sudo rm -f -- ${OTHER_CONF}.20240101.bak"* ]]; then
    pass "under a clock that is behind, the only copy is listed without a removal and its merge copy stays, at exit 5"
else
    fail "a copy the clock check stopped (exit ${pu_rc}): ${out}"
fi
kv_group 2024-01-01
run_pu_rc
if [[ "${pu_rc}" == 4 && -f "${KV_COPY}" && "$(cat "${KV_COPY}-merge")" != stale && "${out}" == *"sudo rm -f -- ${KV_COPY}"* ]]; then
    pass "control: the same copy dated in the past is compared, its removal printed and its merge copy placed"
else
    fail "control: the copy dated in the past (exit ${pu_rc}): ${out}"
fi
kv_group 2024-01-01
ln "${KV_FILE}" "${TESTDIR}/x.conf.link"
printf 'A=1\n' > "${OTHER_CONF}"; cp "${OTHER_CONF}" "${OTHER_CONF}.rpmnew"
run_pu_rc
rm -f "${TESTDIR}/x.conf.link"
if [[ "${pu_rc}" == 5 && -f "${KV_COPY}" && "$(cat "${KV_COPY}-merge")" == stale && "${out}" != *"sudo rm -f -- ${KV_COPY}"* \
      && "$(grep -A1 -xF "  ${KV_COPY}  (before this installation)" <<< "${out}" || true)" == *"copies kept -- the file was not compared"* \
      && ! -e "${OTHER_CONF}.rpmnew" ]]; then
    assert_msg MSG-E8S4 "${out}" "a live file with two links is named"
    pass "beside a live file with two links, its copy takes no removal and its merge copy stays, and a spent pair is removed"
else
    fail "a copy beside a live file with two links (exit ${pu_rc}): ${out}"
fi

# The prune removes a merge copy whose baseline copy is gone, and one beside a copy its file's block compared
# without placing it; one its block placed stays.
kv_group 2024-01-01
printf 'B=1\n' > "${OTHER_CONF}"; printf 'stale\n' > "${OTHER_CONF}.rpmnew-merge"; chmod 600 "${OTHER_CONF}.rpmnew-merge"
SHOWN="${ROOT}/etc/ai-tools/x.json"
printf '{}\n' > "${SHOWN}"; printf '{"a": 1}\n' > "${SHOWN}.rpmnew"
printf 'stale\n' > "${SHOWN}.rpmnew-merge"; chmod 600 "${SHOWN}.rpmnew-merge"
run_pu_rc
if [[ ! -e "${OTHER_CONF}.rpmnew-merge" && "${out}" == *"• removed ${OTHER_CONF}.rpmnew-merge -- this run did not use the previous merge copy"* \
      && ! -e "${SHOWN}.rpmnew-merge" && -f "${SHOWN}.rpmnew" \
      && -f "${KV_COPY}-merge" && "$(cat "${KV_COPY}-merge")" != stale ]]; then
    pass "the prune removes a merge copy without its baseline copy and one its compared block did not place, and keeps a placed one"
else
    fail "the prune over a gone, an unplaced and a placed merge copy (exit ${pu_rc}): ${out}"
fi

# The run leaves a root file named `x.conf.misc.shipped-merge`, a name it does not give a merge copy, and removes
# a merge copy without its baseline copy in the same run, which shows the prune ran.
reset_root
printf 'A=1\n' > "${KV_FILE}"
printf 'mine\n' > "${KV_FILE}.misc.shipped-merge"; printf 'stale\n' > "${KV_FILE}.rpmnew-merge"
chmod 600 "${KV_FILE}.misc.shipped-merge" "${KV_FILE}.rpmnew-merge"
run_pu_rc
if [[ "${pu_rc}" == 0 && "$(cat "${KV_FILE}.misc.shipped-merge" 2>/dev/null)" == mine && ! -e "${KV_FILE}.rpmnew-merge" ]]; then
    pass "the prune leaves a root file whose name is not a merge copy's, and removes a merge copy without its baseline copy"
else
    fail "a name ending in -merge that no baseline copy has (exit ${pu_rc}): ${out}"
fi

# An order that stops ending at the copy discovery chose holds back the file's merge copies for the rest of the run,
# as it does its copies: a newer copy placed after discovery leaves each one. The same group left alone is the control,
# whose older copy's merge copy is removed.
order_group() {
    kv_group 2024-01-01
    printf 'A=1\n#OTHER=1\n' > "${KV_FILE}.rpmnew"; touch -d 2024-02-01 "${KV_FILE}.rpmnew"
}
order_group
pu_sourced "eval \"real_\$(declare -f _ai_tools_admin__print_walk_failures)\"
    _ai_tools_admin__print_walk_failures() { touch -d 2024-03-01 $(printf '%q' "${KV_COPY}"); real__ai_tools_admin__print_walk_failures; }"
if [[ "${check_rc}" == 5 && -f "${KV_FILE}.rpmnew" && -f "${KV_COPY}" && "$(cat "${KV_COPY}-merge" 2>/dev/null)" == stale \
      && "${out}" != *"• removed"* ]]; then
    assert_msg MSG-V3X2 "${out}" "an order that changed after discovery is named"
    pass "an order that changed after discovery leaves the file's merge copies with its copies, at exit 5"
else
    fail "an order that changed after discovery (exit ${check_rc}): ${out}"
fi
order_group
run_pu_rc
if [[ "${pu_rc}" == 4 && ! -e "${KV_COPY}-merge" && -f "${KV_FILE}.rpmnew-merge" ]]; then
    pass "control: with the order unchanged the older copy's merge copy is removed and the newest copy's is placed"
else
    fail "control: the same group with its order unchanged (exit ${pu_rc}): ${out}"
fi

# A file edited between its comparison and its block's close keeps its copy and leaves a warning at exit 4, so the run
# does not close as complete over a copy it kept; the unedited pair is the control, removed at exit 0.
reset_root
printf 'A=1\n' > "${KV_FILE}"; printf 'A=2\n' > "${KV_FILE}.rpmnew"
pu_sourced "eval \"real_\$(declare -f _ai_tools_admin__close_copy_block)\"
    _ai_tools_admin__close_copy_block() { printf 'A=1\nB=3\n' > $(printf '%q' "${KV_FILE}"); real__ai_tools_admin__close_copy_block \"\$@\"; }"
if [[ "${check_rc}" == 4 && -f "${KV_FILE}.rpmnew" && "${out}" == *"copies kept -- the file or its copies changed during this run"* \
      && "${out}" == *"Post-upgrade complete -- 1 warning"* ]]; then
    pass "a file edited before its block closes keeps its copy and is a warning left at exit 4"
else
    fail "a file edited before its block closes (exit ${check_rc}): ${out}"
fi
printf 'A=1\n' > "${KV_FILE}"
run_pu_rc
if [[ "${pu_rc}" == 0 && ! -e "${KV_FILE}.rpmnew" ]]; then
    pass "control: the unedited pair's copy is removed at exit 0"
else
    fail "control: the unedited pair (exit ${pu_rc}): ${out}"
fi

# A cmp that does not compare -- a read that failed at 2, a missing tool at 127 -- is a comparison that did not complete
# and not a difference: a file of a kind this command only shows, and a settings.json whose layout alone differs, each
# keep the copy with no removal printed, at exit 5 interactively and an `error` row under `--check`. The intact cmp is
# the control: a removal printed for the first, the second spent.
cmp_group() {
    reset_root
    printf 'a\n' > "${SHOWN}"; printf 'b\n' > "${SHOWN}.rpmnew"
    printf 'stale\n' > "${SHOWN}.rpmnew-merge"; chmod 600 "${SHOWN}.rpmnew-merge"
    printf '{"a":1}\n' > "${SETTINGS}"; printf '{"a": 1}\n' > "${SETTINGS}.rpmnew"
}
for comparison_status in 2 127; do
    cmp_group
    pu_sourced "cmp() { return ${comparison_status}; }"
    if [[ "${check_rc}" == 5 && -f "${SHOWN}.rpmnew" && -f "${SHOWN}.rpmnew-merge" && -f "${SETTINGS}.rpmnew" && "${out}" != *"sudo rm"* \
          && "${out}" == *"the file ${SHOWN} was not compared with ${SHOWN}.rpmnew: cmp failed (exit status ${comparison_status}) -- the copy is kept"* \
          && "${out}" == *"the file ${SETTINGS} was not compared with ${SETTINGS}.rpmnew: cmp failed while comparing the other settings (exit status ${comparison_status}) -- the copy is kept"* ]]; then
        pass "a cmp at ${comparison_status} keeps each copy with no removal printed, at exit 5"
    else
        fail "a cmp at ${comparison_status} (exit ${check_rc}): ${out}"
    fi
    pu_sourced "cmp() { return ${comparison_status}; }" --check
    if [[ "${check_rc}" == 5 ]] \
            && has_finding MSG-Y3J5 "${SHOWN}" error "contents not compared: cmp failed (exit status ${comparison_status})" contents \
            && has_finding MSG-Y3J5 "${SETTINGS}" error "other settings not compared: cmp failed (exit status ${comparison_status})" settings \
            && ! has_row rpmnew-differs "${SHOWN}" && ! has_row rpmnew-differs "${SETTINGS}"; then
        pass "a cmp at ${comparison_status} is an error row for each file under --check, at exit 5"
    else
        fail "a cmp at ${comparison_status} under --check (exit ${check_rc}): ${out}"
    fi
done
cmp_group
run_pu_rc
if [[ "${pu_rc}" == 4 && "${out}" == *"sudo rm -f -- ${SHOWN}.rpmnew"* && ! -e "${SHOWN}.rpmnew-merge" && ! -e "${SETTINGS}.rpmnew" ]]; then
    pass "control: with cmp intact the shown file's removal is printed and the settings copy is spent"
else
    fail "control: the same files with cmp intact (exit ${pu_rc}): ${out}"
fi

# What the run read before the merge question is read again after it, since the question can wait for minutes. A Yes
# over a settings.json or a copy that changed meanwhile does not merge, at exit 1: the hook the replaced copy declares,
# which the question did not list, is not installed. The unchanged pair is the control, merged at exit 0.
hook_copy() { printf '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"%s"}]}]}}\n' "$1"; }
merge_group() { reset_root; printf '{}\n' > "${SETTINGS}"; hook_copy shown-hook > "${SETTINGS}.rpmnew"; touch -d 2024-01-01 "${SETTINGS}.rpmnew"; }
at_merge_question() {   # at_merge_question <command>: the stub that runs <command> at the merge question, then takes the default
    printf '%s' "ai_tools_msg__confirm() { [[ \"\$1\" != *'Merge these into'* ]] || { $1; }; [[ \"\$2\" == y ]]; }"
}
q_settings="$(printf '%q' "${SETTINGS}")"
hook_copy other-hook > "${TESTDIR}/other-hook.json"; q_other="$(printf '%q' "${TESTDIR}/other-hook.json")"
for replaced in "${SETTINGS}.rpmnew" "${SETTINGS}"; do
    merge_group
    pu_sourced "$(at_merge_question "cp ${q_other} $(printf '%q' "${replaced}")")"
    if [[ "${check_rc}" == 1 && "${out}" == *"+ Stop: shown-hook"* && -f "${SETTINGS}.rpmnew" && "$(sidecars "${SETTINGS}")" == 0 ]] \
            && ! grep -q shown-hook "${SETTINGS}" \
            && { [[ "${replaced}" == "${SETTINGS}" ]] || ! grep -q other-hook "${SETTINGS}"; }; then
        assert_msg MSG-T5E7 "${out}" "a merge whose input changed while the question waited is named"
        pass "${replaced##*/} replaced while the merge question waits: a Yes does not merge, at exit 1"
    else
        fail "${replaced##*/} replaced while the merge question waits (exit ${check_rc}): $(cat "${SETTINGS}") ${out}"
    fi
done
merge_group
pu_sourced "$(at_merge_question :)"
if [[ "${check_rc}" == 0 ]] && grep -q shown-hook "${SETTINGS}"; then
    pass "control: with neither replaced, a Yes merges the hook the question listed, at exit 0"
else
    fail "control: the unchanged pair at the merge question (exit ${check_rc}): ${out}"
fi

# A merge whose backup was not written does not run: the file stays as it was, and the run names the step at exit 1.
merge_group
pu_sourced "eval \"real_\$(declare -f ai_tools_conf__write_backup)\"
    ai_tools_conf__write_backup() { [[ \"\$1\" != ${q_settings} ]] || return 1; real_ai_tools_conf__write_backup \"\$@\"; }"
if [[ "${check_rc}" == 1 && "$(cat "${SETTINGS}")" == '{}' && "${out}" != *"previous file is saved as"* \
      && "${out}" == *"Could not back up ${SETTINGS}. The file is unchanged. Check available disk space and write access to the directory, then run atr admin system post-upgrade again."* ]]; then
    assert_msg MSG-X9F8 "${out}" "a merge without its backup is named as failed"
    pass "a merge whose backup could not be written leaves the file as it was, at exit 1"
else
    fail "a merge whose backup could not be written (exit ${check_rc}): $(cat "${SETTINGS}") ${out}"
fi

# The reports after the merge question read their entries again: a file restored meanwhile does not take the command
# that would write the copy over it, and a refused entry a package replaced with root's own copy does not take
# a removal. Each is one line and a warning at exit 4. The entries left alone are the control, each with its block.
GONE="${ROOT}/etc/ai-tools/gone.conf"
question_group() {
    merge_group
    printf 'A=1\n' > "${GONE}.rpmnew"
    printf 'A=1\n' > "${KV_FILE}"; printf 'A=0\n' > "${KV_FILE}.rpmnew"; chmod 666 "${KV_FILE}.rpmnew"
}
question_group
pu_sourced "$(at_merge_question "printf 'A=9\n' > $(printf '%q' "${GONE}"); chmod 644 $(printf '%q' "${KV_FILE}.rpmnew")")"
if [[ "${check_rc}" == 4 && "$(cat "${GONE}")" == 'A=9' && "${out}" != *"sudo cp -p"* && "${out}" != *"sudo rm"* \
      && "${out}" == *"• kept ${GONE}.rpmnew -- the file changed during this run"* \
      && "${out}" == *"• kept ${KV_FILE}.rpmnew -- the file changed during this run"* ]]; then
    pass "a file restored and a refused entry replaced while the merge question waits each take one line and no command"
else
    fail "the reports over entries that changed while the merge question waited (exit ${check_rc}): ${out}"
fi
question_group
run_pu_rc
if [[ "${pu_rc}" == 4 && "${out}" == *"sudo cp -p -- ${GONE}.rpmnew ${GONE}"* && "${out}" == *"sudo rm -f -- ${KV_FILE}.rpmnew"* ]]; then
    pass "control: the same entries left alone take their blocks and commands"
else
    fail "control: the orphan and the refused entry left alone (exit ${pu_rc}): ${out}"
fi

# A comparison that cannot complete keeps the copy and names the failure, at exit 5, and is not read as current.
# The caller's handling of find_new_keys' status 2 is driven with the function replaced; the read failure itself,
# with the key reader failing over the copy alone, so the real find_new_keys returns that status.
reset_root
printf 'OPERATORS="root"\n' > "${CONF}"; printf '#OPERATORS=[]\n#NEW=1\n' > "${CONF}.rpmnew"
pu_sourced 'ai_tools_conf__find_new_keys() { return 2; }' --check
if [[ "${check_rc}" == 5 && "$(row_detail error "${CONF}")" == "options not compared: "* ]]; then
    pass "a caller given find_new_keys' status 2 writes an error row at exit 5"
else
    fail "find_new_keys at status 2 under --check (exit ${check_rc}): ${out}"
fi
key_read_stub='eval "real_$(declare -f ai_tools_conf__read_keys)"
    ai_tools_conf__read_keys() { [[ "$2" == *.rpmnew ]] && return 1; real_ai_tools_conf__read_keys "$@"; }'
pu_sourced "${key_read_stub}" --check
if [[ "${check_rc}" == 5 && "$(row_detail error "${CONF}")" == "options not compared: ${CONF} or ${CONF}.rpmnew could not be read" ]]; then
    pass "a copy whose keys do not read is an error row naming both files at exit 5"
else
    fail "a copy whose keys do not read under --check (exit ${check_rc}): ${out}"
fi
pu_sourced "${key_read_stub}"
if [[ "${check_rc}" == 5 && -f "${CONF}.rpmnew" && "${out}" != *"every option this version documents is mentioned"* \
      && "${out}" == *"could not compare the options in ${CONF} and ${CONF}.rpmnew because a file could not be read -- the copy is kept"* ]]; then
    assert_msg MSG-X6N4 "${out}" "the interactive run names the options comparison that did not complete"
    pass "the interactive run keeps a copy whose keys do not read, names the comparison, and exits 5"
else
    fail "a copy whose keys do not read, interactively (exit ${check_rc}): ${out}"
fi
# The settings comparisons: the merge probe's scratch copy that a failing cp does not make, and, with the probe
# completing, the temporary directory of the later comparison of the other settings, each its own error in each mode.
reset_root
jq '.permissions.deny -= ["Bash(gpg)"]' "${SHIPPED_SETTINGS}" > "${SETTINGS}"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}.rpmnew"
count_file="$(printf '%q' "${TESTDIR}/mktemp.count")"
later_mktemp="mktemp() {
    if [[ -n \"\${_AI_TOOLS_ADMIN__POST_UPGRADE_SCRATCH:-}\" && \"\${1-}\" == -d ]]; then
        local calls; calls=\$(( \$(cat ${count_file} 2>/dev/null || printf 0) + 1 )); printf '%s' \"\${calls}\" > ${count_file}
        (( calls == 2 )) && return 1
    fi
    command mktemp \"\$@\"; }"
probe_cp='cp() { [[ "${*: -1}" == */probe ]] && return 1; command cp "$@"; }'
settings_stubs=("${probe_cp}" "${later_mktemp}")
settings_labels=("the merge probe's scratch copy" "the later comparison's temporary directory")
settings_check_details=("the merge probe's scratch copy could not be made" "other settings not compared: no temporary directory")
settings_report_reasons=("the merge probe's scratch copy could not be made" "no temporary directory for the other settings")
# Whether the probe completed, read as its "already current" line: absent where its scratch copy failed, present
# where the later allocation did.
settings_probe_lines=(absent present)
for index in "${!settings_stubs[@]}"; do
    rm -f "${TESTDIR}/mktemp.count"
    pu_sourced "${settings_stubs[index]}" --check
    status_check="${check_rc}"; out_check="${out}"
    rm -f "${TESTDIR}/mktemp.count"
    pu_sourced "${settings_stubs[index]}"
    if [[ "${status_check}" == 5 && "$(out="${out_check}"; row_detail error "${SETTINGS}")" == "${settings_check_details[index]}" \
          && "${check_rc}" == 5 && "${out}" == *": ${settings_report_reasons[index]} -- the copy is kept"* \
          && -f "${SETTINGS}.rpmnew" ]] \
          && { [[ "${settings_probe_lines[index]}" == present && "${out}" == *"already current"* ]] \
               || [[ "${settings_probe_lines[index]}" == absent && "${out}" != *"already current"* ]]; }; then
        pass "${settings_labels[index]} that cannot be made is its own error at exit 5 under both runs, and the copy is kept"
    else
        fail "${settings_labels[index]} that cannot be made (exit ${status_check} and ${check_rc}): ${out_check} ${out}"
    fi
done
rm -f "${TESTDIR}/mktemp.count"
printf '{\n' > "${SETTINGS}.rpmnew"; cp "${SHIPPED_SETTINGS}" "${SETTINGS}"
run_check
if [[ "${check_rc}" == 5 && "$(row_detail error "${SETTINGS}")" != "" ]]; then
    pass "a copy that is not JSON is an error row at exit 5"
else
    fail "a copy that is not JSON under --check (exit ${check_rc}): ${out}"
fi

# The entrypoint line after the provider-name rewrite: the relabel helper exits 0 for a reused pin and for a check it
# could not make alike, so its exit 0 reads as a completed reconciliation that names atr admin status. The fixture root
# returns ahead of the helper, so the function is read out of the installed helper as text and run with the helper path
# at /bin/true and /bin/false and its readers stubbed.
for relabel in /bin/true /bin/false; do
    # shellcheck disable=SC2016  # the body is the inner shell's
    el_out="$(env -u AI_TOOLS_POSTUPGRADE_ROOT bash -c '
        eval "$(sed -n "/^_pu_kind_migrate() {/,/^}/p; /^_ai_tools_admin__open_kind_block() {/,/^}/p" "$1")"
        RELABEL_ENTRYPOINT_BIN="$2"; PROVIDERS_LIB=x
        _ai_tools_admin__check_comparison_file() { return 0; }; _pu_say() { printf "%s %s\n" "$1" "$2"; }
        _ai_tools_admin__record_failed_change() { echo FAILED; }; _ai_tools_admin__record_left_item() { :; }; ai_tools_msg__headline() { :; }; _pu_kind_noun() { :; }
        ai_tools_providers__migrate_kinds() { printf "rewritten\tAI_TOOLS_AGENTS\tacme\tagent-acme\n"; }
        _pu_kind_migrate /' _ "${HELPER}" "${relabel}" 2>&1)" || true
    if [[ "${relabel}" == /bin/true ]]; then
        [[ "${el_out}" == *"ok the entrypoint reconciliation completed -- atr admin status reports each agent's pin and label"* \
            && "${el_out}" != *verified* ]] \
            && pass "the relabel helper at exit 0 reads as a completed reconciliation naming atr admin status" \
            || fail "the entrypoint line at exit 0: ${el_out}"
    else
        [[ "${el_out}" == *"err the entrypoint reconciliation reported a problem"* && "${el_out}" == *FAILED* ]] \
            && pass "the relabel helper at exit 1 is an error line, counted as a failed change" \
            || fail "the entrypoint line at exit 1: ${el_out}"
    fi
done
# The rewrite's status is read whole: a status its contract does not give, and 1 without a key left as written, are
# a rewrite that did not complete, a failed change at exit 1; the control, 1 with the key it left, is a warning at exit
# 4.
kind_stubs=("ai_tools_providers__migrate_kinds() { printf 'backup\t/x.bak\n'; return 3; }"
    'ai_tools_providers__migrate_kinds() { return 1; }'
    "ai_tools_providers__migrate_kinds() { printf 'blocked\tAI_TOOLS_AGENTS\tnone\n'; return 1; }")
kind_statuses=(1 1 4)
kind_labels=("a rewrite at status 3" "a rewrite at status 1 without a key left as written" "control: a key left as written")
for index in "${!kind_stubs[@]}"; do
    reset_root
    printf 'OPERATORS="root"\n' > "${CONF}"
    pu_sourced "${kind_stubs[index]}"
    incomplete_line=0; [[ "${out}" == *"the provider name rewrite did not complete (exit status "* ]] && incomplete_line=1
    if [[ "${check_rc}" == "${kind_statuses[index]}" ]] && (( incomplete_line == (kind_statuses[index] == 1) )); then
        pass "${kind_labels[index]} exits ${kind_statuses[index]}"
    else
        fail "${kind_labels[index]} (exit ${check_rc}): ${out}"
    fi
done

# ── (F2) The project registry migration ──────────────────────────────────────────────────────
# Every enrolled operator's `~/.config/ai-tools/allowed-projects` becomes `~/.config/ai-tools/project-registry`,
# unattended: the canonical form of every entry, the old file renamed to the dated .bak, owner and mode kept.
# The operator is the projects user, whose home is read from the account database and prefixed with the fixture root,
# so the operator's real files are not touched.
section "ai-tools-admin system post-upgrade: the project registry migration (unit)"
REG_DIR="${ROOT}${PROJECTS_HOME}/.config/ai-tools"
reg_reset() {   # reg_reset <line>... : a fresh root, the projects user enrolled, its allowed-projects holding <line>s
    reset_root
    printf 'OPERATORS="%s"\n' "${PROJECTS_USER}" > "${CONF}"
    mkdir -p "${REG_DIR}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR}"; chmod 700 "${REG_DIR}"
    printf '%s\n' "$@" > "${REG_DIR}/allowed-projects"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR}/allowed-projects"; chmod 600 "${REG_DIR}/allowed-projects"
}
reg_reset "# my projects" "/srv/p   # the main one" "!/srv/p/vendor" "!/srv/disabled"
reg_before="$(cat "${REG_DIR}/allowed-projects")"
run_check
if [[ "${check_rc}" == 4 ]] && has_finding MSG-C2H5 "${REG_DIR}/allowed-projects" registry-unmigrated \
        "${PROJECTS_USER}: migrates to ${REG_DIR}/project-registry" "${PROJECTS_USER}" \
        && [[ ! -e "${REG_DIR}/project-registry" && "$(cat "${REG_DIR}/allowed-projects")" == "${reg_before}" ]]; then
    pass "--check writes registry-unmigrated for a legacy registry, exits 4 and writes no file"
else
    fail "--check over a legacy registry (exit ${check_rc}): ${out}"
fi
out="$(run_pu)"
reg_bak=("${REG_DIR}"/allowed-projects.*.bak)
if [[ -f "${REG_DIR}/project-registry" && ! -e "${REG_DIR}/allowed-projects" && -f "${reg_bak[0]}" \
        && "$(cat "${REG_DIR}/project-registry")" == "# ai-tools-project-registry-format: 1.0"$'\n'"$(printf '%-38s  %s' "@ /srv/p" "# the main one")"$'\n'"  ! /srv/p/vendor"$'\n'"! /srv/disabled" \
        && "$(cat "${reg_bak[0]}")" == "${reg_before}" \
        && "$(stat -c '%U %a' "${REG_DIR}/project-registry")" == "${PROJECTS_USER} 600" ]]; then
    pass "the run writes ~/.config/ai-tools/project-registry in canonical form, at the source's owner and mode, and keeps the .bak"
else
    fail "the migration: $(ls -la "${REG_DIR}" 2>&1 | tail -n +2 | tr '\n' '~'): ${out}"
fi
if grep -qF -- "! /srv/disabled" <<<"${out}" && grep -qF -- "% /srv/disabled" <<<"${out}"; then
    pass "a '!' line no project encloses is named with the '%' line that disables it"
else
    fail "the plan's note for !/srv/disabled: ${out}"
fi
# One '!' line here is unenclosed (/srv/p/vendor is an excluded path inside /srv/p), and the block counts it once.
if grep -qF -- "1 '!' line(s) above read as excluded paths in format 1.0" <<<"${out}"; then
    pass "the block closes by counting the '!' lines no project encloses, with the edit that disables one"
else
    fail "the closing count of unenclosed '!' lines: ${out}"
fi
run_check
if [[ "${check_rc}" == 0 ]] && ! grep -qF registry- <<<"${out}"; then
    pass "a migrated registry is not a finding, and a rerun has nothing to migrate"
else
    fail "--check after the migration (exit ${check_rc}): ${out}"
fi
# The registries collector reads OPERATORS with its status: a read that does not complete is an error row
# under `--check` and, in the interactive run, which reads the collector's status as `--check` does, a line at exit 5
# with the registry left as written; the control is the first case of this section.
read_list_stub='eval "real_$(declare -f ai_tools_conf__read_list)"
    ai_tools_conf__read_list() { [[ "$3" == OPERATORS ]] && return 2; real_ai_tools_conf__read_list "$@"; }'
reg_reset "/srv/p"
pu_sourced "${read_list_stub}" --check
check_status="${check_rc}"; check_out="${out}"
pu_sourced "${read_list_stub}"
if [[ "${check_status}" == 5 ]] && (out="${check_out}"; has_finding MSG-Y3J5 "${CONF}" error "the registries collector failed (exit status 2)" registries) \
        && [[ "${check_rc}" == 5 && -f "${REG_DIR}/allowed-projects" && ! -e "${REG_DIR}/project-registry" ]]; then
    assert_msg MSG-S2N6 "${out}" "a registry listing that did not complete is named"
    pass "an OPERATORS read that does not complete is an error row and a line at exit 5, the registry left as written"
else
    fail "an OPERATORS read that does not complete (exit ${check_status} and ${check_rc}): ${check_out} ${out}"
fi
# An enrolled name with no account on this host: the registries collector skips it and reads the other operators,
# so the check and the run end as they do with the projects user alone, with no `registries` error row. The name exists
# on no host; a row that enrols a real example account reads differently on a host that has it and in a container
# that does not, which is how this one was found.
reg_reset "/srv/p"
printf 'OPERATORS=[%s, absent.op]\n' "${PROJECTS_USER}" > "${CONF}"
run_check
if [[ "${check_rc}" == 4 ]] && has_finding MSG-C2H5 "${REG_DIR}/allowed-projects" registry-unmigrated \
        "${PROJECTS_USER}: migrates to ${REG_DIR}/project-registry" "${PROJECTS_USER}" \
        && ! grep -q $'\tregistries\t' <<<"${out}"; then
    pass "--check skips an enrolled name with no account and reads the other operators"
else
    fail "--check with an enrolled name that has no account (exit ${check_rc}): ${out}"
fi
out="$(run_pu)"
if [[ -f "${REG_DIR}/project-registry" && ! -e "${REG_DIR}/allowed-projects" ]] \
        && ! grep -qF absent.op <<<"${out}"; then
    pass "the run migrates the other operators' registries and does not name the absent account"
else
    fail "the run with an enrolled name that has no account: $(ls "${REG_DIR}" 2>&1 | tr '\n' ' '): ${out}"
fi
# A line the legacy grammar refuses: a finding carrying the library's line -- its number, its fault and its code --
# and the plain run leaves the file and does not write `~/.config/ai-tools/project-registry`.
reg_reset "/srv/p" "vendor"
run_check
if [[ "${check_rc}" == 4 ]] && awk -F '\t' -v f="${REG_DIR}/allowed-projects" 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["code"] == "MSG-G6H4" && $col["finding"] == "registry-invalid" && $col["subject"] == f \
            && index($col["detail"], "line 2: unknown-form") && index($col["detail"], "MSG-B8U2") { found = 1 }
        END { exit !found }' <<< "${out}"; then
    pass "--check writes registry-invalid for a legacy registry the grammar refuses, naming the line and its fault"
else
    fail "--check over a refused legacy registry: ${out}"
fi
reg_refused_before="$(cat "${REG_DIR}/allowed-projects")"
run_pu_rc
if [[ "${pu_rc}" == 4 && -f "${REG_DIR}/allowed-projects" && ! -e "${REG_DIR}/project-registry" \
      && "$(cat "${REG_DIR}/allowed-projects")" == "${reg_refused_before}" ]] && grep -qF "not migrated" <<<"${out}"; then
    pass "the run leaves a refused source as written, writes no ~/.config/ai-tools/project-registry, says so, and exits 4"
else
    fail "the run over a refused source (exit ${pu_rc}): ${out}"
fi
# A migration whose write fails is a failed change: exit 1, the source as written.
reg_reset "/srv/p"
pu_sourced 'ai_tools_conf__migrate_registry() { AI_TOOLS_CONF__MIGRATION_REFUSAL="the new file could not be written"; return 1; }'
if [[ "${check_rc}" == 1 && -f "${REG_DIR}/allowed-projects" && ! -e "${REG_DIR}/project-registry" ]]; then
    pass "a migration whose write fails exits 1 and leaves the source as written"
else
    fail "a migration whose write failed (exit ${check_rc}): ${out}"
fi
# A source at another mode is the migration's refusal too, read by `--check` before any write.
reg_reset "/srv/p"; chmod 644 "${REG_DIR}/allowed-projects"
run_check
if has_finding MSG-G6H4 "${REG_DIR}/allowed-projects" registry-invalid "${REG_DIR}/allowed-projects is mode 644, not 600" \
        "${PROJECTS_USER}"; then
    pass "--check names a source at a mode other than 600 as registry-invalid"
else
    fail "--check over a 644 source: ${out}"
fi
# An exclusion through a link in a directory the sandbox group can write: the grammar accepts the line, and the launch
# gate refuses the file (MSG-Y5N6). Both readings here are the gate's, as root over the operator's own file.
REG_LINK="${TESTDIR}/reglink"
rm -rf "${REG_LINK}"; mkdir -p "${REG_LINK}/real/hidden" "${REG_LINK}/gw"; ln -s "${REG_LINK}/real" "${REG_LINK}/gw/link"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_LINK}"; chmod 2775 "${REG_LINK}/gw"
reg_link_reset() {   # reg_link_reset <legacy|current> <exclusion-path>
    reg_reset "/srv/p" "!$2"
    [[ "$1" == current ]] || return 0
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "@ /srv/p" "!$2" > "${REG_DIR}/project-registry"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR}/project-registry"; chmod 600 "${REG_DIR}/project-registry"
    rm -f "${REG_DIR}/allowed-projects"
}
# link_finding <file> : the --check stream holds a registry-invalid row for <file> whose detail carries MSG-Y5N6.
link_finding() {
    awk -F '\t' -v f="$1" 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["code"] == "MSG-G6H4" && $col["finding"] == "registry-invalid" && $col["subject"] == f \
            && index($col["detail"], "MSG-Y5N6") { found = 1 } END { exit !found }' <<< "${out}"
}
reg_link_reset current "${REG_LINK}/gw/link/hidden"
run_check
if [[ "${check_rc}" == 4 ]] && link_finding "${REG_DIR}/project-registry"; then
    pass "--check writes registry-invalid naming MSG-Y5N6 for an exclusion through a link the gate refuses"
else
    fail "--check over a current registry with a linked exclusion (exit ${check_rc}): ${out}"
fi
out="$(run_pu)"
if grep -qF "MSG-Y5N6" <<<"${out}" && grep -qF "no session starts under it" <<<"${out}"; then
    pass "the run prints the library's MSG-Y5N6 line and that no session starts under the file"
else
    fail "the run over a linked exclusion: ${out}"
fi
reg_link_reset legacy "${REG_LINK}/gw/link/hidden"
run_check
if link_finding "${REG_DIR}/allowed-projects" && has_finding MSG-C2H5 "${REG_DIR}/allowed-projects" registry-unmigrated \
        "${PROJECTS_USER}: migrates to ${REG_DIR}/project-registry" "${PROJECTS_USER}"; then
    pass "a legacy registry with a linked exclusion is registry-invalid and registry-unmigrated"
else
    fail "--check over a legacy registry with a linked exclusion: ${out}"
fi
out="$(run_pu)"
if [[ -f "${REG_DIR}/project-registry" && ! -e "${REG_DIR}/allowed-projects" ]] && grep -qF "MSG-Y5N6" <<<"${out}"; then
    pass "the legacy file migrates, and the block names the linked exclusion after its rows"
else
    fail "the migration of a legacy registry with a linked exclusion: ${out}"
fi
# The control: the same exclusion written as the real path.
reg_link_reset current "${REG_LINK}/real/hidden"
run_check
if [[ "${check_rc}" == 0 ]] && ! grep -qF registry- <<<"${out}"; then
    pass "control: the exclusion written as the real path is not a finding"
else
    fail "the real-path control (exit ${check_rc}): ${out}"
fi
reg_link_reset legacy "${REG_LINK}/real/hidden"
run_check
if ! grep -qF registry-invalid <<<"${out}" && grep -qF registry-unmigrated <<<"${out}"; then
    pass "control: a legacy file with the real path is registry-unmigrated alone"
else
    fail "the legacy real-path control: ${out}"
fi
rm -rf "${REG_LINK}"
# A format 1.0 file an earlier development build wrote, bare paths and comment lines, is not rewritten: every reader
# refuses it, and the run names the line and its remedy and leaves the file for the operator's one edit.
reg_reset "/srv/p"; rm -f "${REG_DIR}/allowed-projects"
printf '%s\n' "# ai-tools-project-registry-format: 1.0" "# my projects" "/srv/p" > "${REG_DIR}/project-registry"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${REG_DIR}/project-registry"; chmod 600 "${REG_DIR}/project-registry"
reg_before="$(cat "${REG_DIR}/project-registry")"
run_check
if [[ "${check_rc}" == 4 ]] && awk -F '\t' -v f="${REG_DIR}/project-registry" 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next }
        $col["code"] == "MSG-G6H4" && $col["finding"] == "registry-invalid" && $col["subject"] == f \
            && index($col["detail"], "comment-line") { found = 1 } END { exit !found }' <<< "${out}"; then
    pass "--check writes registry-invalid for a 1.0 file not in canonical form, naming the line's fault"
else
    fail "--check over a 1.0 file not in canonical form (exit ${check_rc}): ${out}"
fi
run_pu_rc
if [[ "${pu_rc}" == 4 && "$(cat "${REG_DIR}/project-registry")" == "${reg_before}" ]] && grep -qF "comment-line" <<<"${out}" \
        && grep -qF "no session starts under it" <<<"${out}"; then
    pass "the run reports a current registry the gate refuses with its remedy, leaves it as written, and exits 4"
else
    fail "the run over a 1.0 file not in canonical form (exit ${pu_rc}): ${out}"
fi
reset_root

# ── (G) Dispatch ─────────────────────────────────────────────────────────────────────────────
reset_root
if out="$(setsid env AI_TOOLS_POSTUPGRADE_ROOT="${ROOT}" "${HELPER}" system post-upgrade extra \
        < /dev/null 2>&1)"; then
    fail "accepted an argument the command does not take"
else
    assert_msg MSG-S9M6 "${out}" "an argument is refused with the usage, not silently ignored"
fi

finish
