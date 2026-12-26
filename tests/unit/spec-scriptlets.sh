#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/spec-scriptlets.sh
# Static check over packaging/ai-tools.spec: every scriptlet section that calls a library function checks,
# with `declare -F`, that the installed library defines each function it calls, and exits 0 when one is missing.
#
# rpm runs a scriptlet from the package it belongs to over the files on disk at that moment. In an upgrade those are
# the new release's libraries, and the old release's %triggerin and its erase-guarded %preun/%postun run against them,
# so a function the new release renamed is reached by a scriptlet that does not know the new name. The guard turns
# that into one line and a skip the installed version's own scriptlet covers. Pure text over the spec; skips outside
# a checkout. %prep and the build sections are not read: they call this tree's own library.
#
# Two further reads over the erase scriptlets, each a property a package host alone would otherwise show: no agent
# %preun nulls the relabel helper's stderr, the stream its deferred-cleanup warning is on; and the selinux %postun reads
# the sandbox account's sessions ahead of its first policy-store write and reverts each agent's declared paths
# between the two, read as source order over its command lines. Source order does not show that the writes wait
# on the reading; unit/spec-selinux-erase.sh runs the scriptlet under stubs for that. The selinux %post is read for its
# walks over the trees the sandbox account writes: each runs ai-tools-relabel-tree at the canonical path with its exit
# status kept, the section does not take a session reading or run restorecon over those trees, and it runs the agent
# relabel once its lock is released. The nodejs %posttrans is read for its reload of the sandbox account's user manager:
# taken only while that manager's user@ unit is active, a failed reload reported under its code, and the section closing
# on `:` so the transaction completes either way.
#
# Its last section reads the spec through RPM's macro expansion, which every scriptlet body passes
# through before the shell does (the spec's preamble states the escaping rule): no scriptlet carries a percent run
# of odd length ahead of an opening parenthesis, which RPM runs as a command at parse time; and, where `rpmspec` is
# on the host, the spec parses with an empty stderr, and the two parameter expansions a scriptlet's result turns on are
# evaluated from the parsed text.
#
# Each agent package's %preun is run from the parsed text too, over stubs of the helpers it calls: an erase ends every
# session ahead of its removal and goes on whatever the stop did, and an upgrade does not stop one.
#
# The transaction file trigger of ai-tools-base is run from the parsed text over a stub of the helper it calls,
# with streams the checkout's own writer prints: what it says at each exit of the check, and that a reading
# that does not complete is one line. What the line rests on is providers.rule.md's.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPEC="${ROOT}/packaging/ai-tools.spec"
section "spec scriptlets check the library functions they call (unit)"

if [[ ! -r "${SPEC}" ]]; then
    skip "spec scriptlets" "not a source checkout (no ${SPEC})"
    finish; exit
fi

# One record per scriptlet section ahead of the %changelog line: the header line, then the section's text with newlines
# folded, separated by a form feed. A section runs from a scriptlet header to the next line that opens a section,
# which a line opening with another macro does not: base's %post opens with %systemd_post and its %pre closes
# on the sysusers
# macro.
scriptlet_header='^%(pre|post|preun|postun|pretrans|posttrans|triggerin|triggerun|triggerpostun|transfiletriggerin|transfiletriggerpostun)( |$)'
section_header='^%(package|description|prep|build|install|check|files|pre|post|preun|postun|pretrans|posttrans|triggerin|triggerun|triggerpostun|transfiletriggerin|transfiletriggerpostun)( |$)'
mapfile -d $'\f' -t sections < <(
    awk -v hdr="${scriptlet_header}" -v any="${section_header}" '
        /^%changelog/ { exit }
        $0 ~ any { if (open) printf "\f"; open = ($0 ~ hdr); if (open) printf "%s\n", $0; next }
        open { printf "%s\n", $0 }
    ' "${SPEC}"
)

# The control: base's %post opens with a systemd macro, and the reader keeps it to the block that closes it.
base_post_read=0
for sec in "${sections[@]}"; do
    [[ "${sec%%$'\n'*}" == "%post -n ai-tools-base" && "${sec}" == *"steps this host still needs"* ]] && base_post_read=1
done
if (( base_post_read )); then
    pass "the reader keeps a scriptlet whole past a systemd macro (base's %post is read to its closing block)"
else
    fail "the reader ends base's %post at its systemd macro, so the checks below do not cover it"
fi

checked=0
for sec in "${sections[@]}"; do
    header="${sec%%$'\n'*}"
    # The functions the section calls, read off its code lines alone, since a comment may name one, and the functions
    # its `declare -F` guards name.
    code="$(grep -vE '^[[:space:]]*#' <<< "${sec}" || true)"
    mapfile -t called < <(grep -oE '\b_?ai_tools_[a-z0-9_]+__[a-z0-9_]+\b' <<< "${code}" | sort -u)
    (( ${#called[@]} > 0 )) || continue
    mapfile -t declared < <(grep -oE 'declare -F( +_?ai_tools_[a-z0-9_]+__[a-z0-9_]+)+' <<< "${code}" \
        | grep -oE '\b_?ai_tools_[a-z0-9_]+__[a-z0-9_]+\b' | sort -u)
    missing=()
    for fn in "${called[@]}"; do
        found=0
        for d in "${declared[@]}"; do [[ "${d}" == "${fn}" ]] && { found=1; break; }; done
        (( found )) || missing+=("${fn}")
    done
    guards_exit=1
    while IFS= read -r line; do
        [[ "${line}" == *'exit 0'* ]] || guards_exit=0
    done < <(grep -oE 'declare -F[^;]*;?[^;]*' <<< "${code}" | grep -E '\|\|' || true)
    if (( ${#missing[@]} == 0 )) && (( guards_exit )); then
        pass "${header}: declare -F guards every library function it calls (${#called[@]})"  # prose-check: ignore
    elif (( ${#missing[@]} > 0 )); then
        fail "${header}: called without a declare -F guard: ${missing[*]}"
    else
        fail "${header}: a declare -F guard does not exit 0 when a function is missing"
    fi
    checked=$(( checked + 1 ))
done

if (( checked == 0 )); then
    fail "no scriptlet section calling a library function was found; the parser or the spec changed shape"
else
    pass "${checked} scriptlet section(s) call a library function and were checked"
fi

# A journal query a scriptlet prints pairs the tag with the uid that writes the records, which is root in every
# scriptlet: a tag alone also selects a line another account logged under it.
query_count=0 unscoped_queries=()
for sec in "${sections[@]}"; do
    while IFS= read -r query; do
        [[ -n "${query}" ]] || continue
        query_count=$(( query_count + 1 ))
        [[ "${query}" == *' _UID=0' ]] || unscoped_queries+=("${sec%%$'\n'*}: ${query}")
    done < <(grep -vE '^[[:space:]]*#' <<< "${sec}" | grep -oE 'journalctl -t [a-z-]+( _UID=[0-9]+)?' || true)
done
if (( query_count > 0 && ${#unscoped_queries[@]} == 0 )); then
    pass "each of the ${query_count} journal queries the scriptlets print names root's uid beside its tag"
else
    fail "journal queries without root's uid, of ${query_count} read: ${unscoped_queries[*]:-none was found}"
fi

section "the erase scriptlets keep the helper's stderr and gate the store on the sessions (unit)"

# ai-tools-relabel-agent --remove prints its deferred-cleanup warning on stderr (the config directory left labelled
# while a session runs, with the restorecon the operator owes), so a %preun that nulls that stream hides the one line
# the erase has to show. Read over the whole spec: every agent package's %preun runs the helper.
nulled="$(grep -nE 'relabel-agent --remove.*2>&1' "${SPEC}" || true)"
if [[ -z "${nulled}" ]]; then
    pass "no agent %preun nulls the relabel helper's stderr"
else
    fail "an agent %preun nulls the relabel helper's stderr: ${nulled//$'\n'/; }"
fi

# The selinux %postun's first policy-store write (a rule delete, the module unload) follows its reading of the sandbox
# account's sessions. Read as source order over the section's command lines: an echo or printf line names those commands
# in the text it prints, so each is dropped first.
postun_code=""
for sec in "${sections[@]}"; do
    [[ "${sec%%$'\n'*}" == "%postun -n ai-tools-selinux" ]] || continue
    postun_code="$(grep -vE '^[[:space:]]*(#|echo |printf )' <<< "${sec}" || true)"
done
if [[ -z "${postun_code}" ]]; then
    fail "the selinux %postun section was not found; the parser or the spec changed shape"
else
    read_hits="$(grep -nE 'ai_tools_sessions__read_live_session_state' <<< "${postun_code}" || true)"
    write_hits="$(grep -nE 'semanage fcontext -d|semodule .*-r ' <<< "${postun_code}" || true)"
    read_line="${read_hits%%:*}"; write_line="${write_hits%%:*}"
    if [[ -n "${read_line}" && -n "${write_line}" ]] && (( read_line < write_line )); then
        pass "the selinux %postun reads the sessions (line ${read_line}) ahead of its first store write (line ${write_line})"
    else
        fail "the selinux %postun does not read the sessions ahead of its first store write (read: '${read_line}', write: '${write_line}')"
    fi
    # Each agent's declared paths are reverted while the policy still defines their types: the library's unlabel, behind
    # its `declare -F` guard, after the reading and ahead of the rule sweep.
    guard_hits="$(grep -nE 'declare -F ai_tools_relabel__unlabel_agent_paths .*\|\| .*exit 0' <<< "${postun_code}" || true)"
    unlabel_hits="$(grep -nE 'ai_tools_relabel__unlabel_agent_paths "' <<< "${postun_code}" || true)"
    guard_line="${guard_hits%%:*}"; unlabel_line="${unlabel_hits%%:*}"
    if [[ -n "${guard_line}" && -n "${unlabel_line}" && -n "${read_line}" && -n "${write_line}" ]] \
            && (( read_line < guard_line && guard_line < unlabel_line && unlabel_line < write_line )); then
        pass "the selinux %postun reverts each agent's declared paths behind a declare -F guard (line ${guard_line}), between the reading and its first store write"
    else
        fail "the selinux %postun does not revert the agents' paths between the reading and the first store write (guard: '${guard_line}', unlabel: '${unlabel_line}', write: '${write_line}')"
    fi
fi

section "the selinux %post labels the sandbox account's trees through the walker (unit)"

# list_post_walk_findings <section>: print each way the section departs from the walk the selinux %post makes
# over /opt/ai-tools and the clone area -- a tree without its _walk_account_tree call, no `realpath -e` ahead
# of a walker call whose status is kept, a walker call whose status `|| :` discards, a session reading, a restorecon
# over one of those trees, and no relabel-agent call after the lock's release -- one per line, over its code lines.
# shellcheck disable=SC2016  # the patterns match the spec's literal %{...} text
list_post_walk_findings() {
    local code tree realpath_line walker_line release_line agent_line
    code="$(grep -vE '^[[:space:]]*(#|echo |printf )' <<< "$1" || true)"
    for tree in /opt/ai-tools /var/opt/ai-tools/sandbox-projects; do
        grep -qxE "[[:space:]]*_walk_account_tree ${tree}" <<< "${code}" || printf 'no walk over %s\n' "${tree}"
    done
    realpath_line="$(grep -m1 -nF 'realpath -e -- "$1"' <<< "${code}")"; realpath_line="${realpath_line%%:*}"
    walker_line="$(grep -m1 -nF 'ai-tools-relabel-tree -- "${_canonical}" 2>&1 >/dev/null) || _walk_rc=$?' <<< "${code}")"
    walker_line="${walker_line%%:*}"
    if ! { [[ -n "${realpath_line}" && -n "${walker_line}" ]] && (( realpath_line < walker_line )); }; then
        printf 'no realpath -e ahead of a walker call with its status kept\n'
    fi
    grep -E 'ai-tools-relabel-tree -- .*\|\| :' <<< "${code}" | sed 's/^/the status is discarded: /' || true
    grep -E '_sandbox_session_state' <<< "${code}" | sed 's/^/a session reading: /' || true
    grep -E 'restorecon[[:space:]]+-[A-Za-z]+[[:space:]][^;|&]*(/opt/ai-tools([[:space:]/]|$)|sandbox-projects)' <<< "${code}" \
        | sed 's/^/a restorecon: /' || true
    release_line="$(grep -m1 -nE '^[[:space:]]*exec 9>&-' <<< "${code}")"; release_line="${release_line%%:*}"
    agent_line="$(grep -m1 -nF 'ai-tools-relabel-agent >/dev/null' <<< "${code}")"; agent_line="${agent_line%%:*}"
    if ! { [[ -n "${release_line}" && -n "${agent_line}" ]] && (( release_line < agent_line )); }; then
        printf 'no relabel-agent call after the lock release\n'
    fi
}
# shellcheck disable=SC2016  # the control lines are spec text, read and not expanded
post_control="$(printf '%s\n' '%post -n ai-tools-selinux' \
    '    _walk_account_tree /opt/ai-tools' \
    '    %{ai_libexecdir}/ai-tools-relabel-tree -- /var/opt/ai-tools/sandbox-projects >/dev/null 2>&1 || :' \
    '    _sandbox_session_state=$(read)' '    restorecon -R /opt/ai-tools >/dev/null 2>&1 || :' \
    '    %{ai_libexecdir}/ai-tools-relabel-agent >/dev/null 2>&1 || :' '    exec 9>&-')"
post_section=""
for sec in "${sections[@]}"; do
    [[ "${sec%%$'\n'*}" == "%post -n ai-tools-selinux" ]] && post_section="${sec}"
done
if [[ "$(list_post_walk_findings "${post_control}" | grep -c .)" -ne 6 ]]; then
    fail "control: the reader does not flag a missing walk, a missing realpath, a discarded status, a session reading, a restorecon and a relabel-agent ahead of the release, so the check below cannot fail"
elif [[ -z "${post_section}" ]]; then
    fail "the selinux %post section was not found; the parser or the spec changed shape"
else
    pass "the reader flags a missing walk, a missing realpath, a discarded status, a session reading, a restorecon and a relabel-agent ahead of the release (control)"
    post_findings="$(list_post_walk_findings "${post_section}")"
    if [[ -z "${post_findings}" ]]; then
        pass "the selinux %post walks /opt/ai-tools and the clone area at their canonical paths, their status kept, with no session reading, and runs the agent relabel once the lock is released"
    else
        fail "the selinux %post: ${post_findings//$'\n'/; }"
    fi
fi

section "the nodejs %posttrans reloads the sandbox account's manager and reports a reload that failed (unit)"

# list_user_reload_findings <section>: print each way the section departs from the reload of the sandbox account's user
# manager -- no is-active read of that manager's user@ unit ahead of the reload, no reload, a reload whose status `|| :`
# discards, no MSG-M2U5 report on the reload's failure, and a section that does not close on `:` -- one per line,
# over its code lines. A printf line is kept, since the report is one, and the reload is matched at the start of a line,
# so the command the report names is not read as the reload.
list_user_reload_findings() {
    local code active_line reload_line report_line last
    code="$(grep -vE '^[[:space:]]*#' <<< "$1" || true)"
    active_line="$(grep -nE 'systemctl is-active --quiet "user@\$\{[a-z_]+\}\.service"' <<< "${code}" || true)"
    active_line="${active_line%%:*}"
    reload_line="$(grep -nE '^[[:space:]]*systemctl --user -M ai-tools@\.host daemon-reload' <<< "${code}" || true)"
    reload_line="${reload_line%%:*}"
    report_line="$(grep -nE '^[[:space:]]*\|\| printf .MSG-M2U5\\n' <<< "${code}" || true)"
    report_line="${report_line%%:*}"
    if [[ -z "${reload_line}" ]]; then
        printf 'no reload of the sandbox manager\n'
    elif ! { [[ -n "${active_line}" ]] && (( active_line < reload_line )); }; then
        printf 'no is-active read of the manager ahead of the reload\n'
    fi
    grep -E '^[[:space:]]*systemctl --user -M ai-tools@\.host daemon-reload.*\|\| :' <<< "${code}" \
        | sed 's/^/the status is discarded: /' || true
    if ! { [[ -n "${reload_line}" && -n "${report_line}" ]] && (( report_line == reload_line + 1 )); }; then
        printf 'no MSG-M2U5 report on a failed reload\n'
    fi
    last="$(grep -vE '^[[:space:]]*$' <<< "${code}" | tail -n 1)"
    [[ "${last}" =~ ^[[:space:]]*:[[:space:]]*$ ]] || printf 'the section does not close on :\n'
}
# The control is the form that reloads unconditionally and discards the failure.
reload_control="$(printf '%s\n' '%posttrans -n ai-tools-integration-nodejs' \
    'systemctl start ai-tools-relabel.path 2>/dev/null || :' \
    'systemctl --user -M ai-tools@.host daemon-reload 2>/dev/null || :' 'true')"
posttrans_section=""
for sec in "${sections[@]}"; do
    [[ "${sec%%$'\n'*}" == "%posttrans -n ai-tools-integration-nodejs" ]] && posttrans_section="${sec}"
done
if [[ "$(list_user_reload_findings "${reload_control}" | grep -c .)" -ne 4 ]]; then
    fail "control: the reader does not flag a missing is-active read, a discarded status, a missing report and a close other than :, so the check below cannot fail"
elif [[ -z "${posttrans_section}" ]]; then
    fail "the nodejs %posttrans section was not found; the parser or the spec changed shape"
else
    pass "the reader flags a missing is-active read, a discarded status, a missing report and a close other than : (control)"
    reload_findings="$(list_user_reload_findings "${posttrans_section}")"
    if [[ -z "${reload_findings}" ]]; then
        pass "the nodejs %posttrans reloads the sandbox manager only while it runs, reports a failed reload under MSG-M2U5, and closes on :"
    else
        fail "the nodejs %posttrans: ${reload_findings//$'\n'/; }"
    fi
fi

section "the scriptlets reach the shell as written through RPM's macro expansion (unit)"

# list_odd_paren_runs <text>: print each run of percents directly ahead of `(` whose length is odd -- the form RPM runs
# as a shell command while it parses the spec. An even run is an escaped percent, which reaches the shell halved.
list_odd_paren_runs() {
    local run
    while IFS= read -r run; do
        (( ${#run} % 2 == 0 )) || printf '%s\n' "${run}"
    done < <(grep -oE '%+\(' <<< "$1" | sed 's/($//' || true)
}
# shellcheck disable=SC2016  # the control lines are spec text, read and not expanded
if [[ -n "$(list_odd_paren_runs 'x="${p%(/.*)?}"')" && -z "$(list_odd_paren_runs 'x="${p%%(/.*)?}"')" ]]; then
    odd_runs=""
    for sec in "${sections[@]}"; do
        [[ -z "$(list_odd_paren_runs "${sec}")" ]] || odd_runs+="${sec%%$'\n'*}; "
    done
    if [[ -z "${odd_runs}" ]]; then
        pass "no scriptlet carries an unescaped %( for RPM to run at parse time"
    else
        fail "a scriptlet carries an unescaped %( that RPM runs as a command at parse time: ${odd_runs}"
    fi
else
    fail "the percent-run reader does not tell %( from %%( on its control lines"
fi

if ! command -v rpmspec >/dev/null 2>&1; then
    note "rpmspec" "absent on this host; the parsed-spec checks did not run"
else
    parse_err="$(mktemp)"
    parsed="$(rpmspec -P --define "_sourcedir ${ROOT}/packaging" "${SPEC}" 2>"${parse_err}" || true)"
    parse_errors="$(cat "${parse_err}")"; rm -f "${parse_err}"
    if [[ -n "${parsed}" && -z "${parse_errors}" ]]; then
        pass "rpmspec -P parses the spec with an empty stderr"
    else
        fail "rpmspec -P reported while parsing the spec: ${parse_errors//$'\n'/; }"
    fi
    # The selinux %post's former-module swap keys on the first word of each registry row, and the %postun's project
    # restore line on the literal ahead of a project rule's `(/.*)?`; each expansion is evaluated as RPM ships it.
    group_line="$(grep -m1 -E '^[[:space:]]*_old_group_mod=' <<< "${parsed}" | sed 's/^[[:space:]]*//' || true)"
    literal_line="$(grep -m1 -E '^[[:space:]]*literal="\$\{pattern' <<< "${parsed}" | sed 's/^[[:space:]]*//' || true)"
    # shellcheck disable=SC2016  # the child shells expand these, not this one
    if [[ -n "${group_line}" ]] \
            && [[ "$(bash -c '_row="$1"; eval "$2"; printf "%s" "${_old_group_mod}"' _ "ai_tools_netcore localipc buildexec" "${group_line}")" == ai_tools_netcore ]] \
            && [[ "$(bash -c '_row="$1"; eval "$2"; printf "%s" "${_old_group_mod}"' _ "ai_tools_apphost memfdexec" "${group_line}")" == ai_tools_apphost ]]; then
        pass "the shipped %post reads each former module as its row's first word: ${group_line%%;*}"
    else
        fail "the shipped %post does not read a row's first word as the former module: '${group_line}'"
    fi
    # shellcheck disable=SC2016  # the child shell expands these, not this one
    if [[ -n "${literal_line}" ]] \
            && [[ "$(bash -c 'pattern="$1"; eval "$2"; printf "%s" "${literal}"' _ '/home/op/app\.v1(/.*)?' "${literal_line}")" == '/home/op/app\.v1' ]]; then
        pass "the shipped %postun takes the literal ahead of a project rule's (/.*)?: ${literal_line}"
    else
        fail "the shipped %postun does not take a project rule's literal: '${literal_line}'"
    fi
    # The base %post's closing block names the steps only an administrator can take. It runs as RPM ships it,
    # under /bin/sh with the readings set: a missing toolchain and a missing operator print their commands, and the same
    # block with every reading clear prints nothing (the control).
    steps="$(awk '/^%post -n ai-tools-base/ { open = 1; next } open && /^%[a-z]/ { exit }
                  open && /^if \[ "\$\{_at_toolchain\}/ { block = 1 } block { print } block && /^fi$/ { exit }' <<< "${parsed}")"
    owed="$(_at_toolchain=1 _at_operator=1 _at_path="" sh -c "${steps}" 2>&1 || true)"
    settled="$(_at_toolchain=0 _at_operator=0 _at_path="" sh -c "${steps}" 2>&1 || true)"
    if [[ -n "${steps}" && "${owed}" == *"atr admin system bootstrap"*"atr admin operators add"* && -z "${settled}" ]]; then
        pass "the base %post names the steps a host still needs, and is silent on a host that needs none"
    else
        fail "the base %post's steps: owed '${owed//$'\n'/ | }', settled '${settled//$'\n'/ | }'"
    fi
    # The %post's PATH-ordering step, from its first line to the block that prints the repointed files, then the closing
    # block, over a library whose two readers answer fixture rows: every state the reading names takes one step
    # an administrator can end, an account whose write failed is named from the repoint alone, and a host
    # with no finding prints nothing (the control).
    mktestdir
    init_step="$(awk '/^%post -n ai-tools-base/ { open = 1; next } open && /^%[a-z]/ { exit }
                      open && /^_at_init=""$/ { block = 1 } block && /^# Name an agent of an enabled launcher/ { exit } block { print }' <<< "${parsed}")"
    mkdir "${TESTDIR}/init-lib"
    : > "${TESTDIR}/init-lib/conf.lib.sh"
    # shellcheck disable=SC2016  # the stub library's own expansions
    printf '%s\n' 'ai_tools_operator__load_operators() { AI_TOOLS_OPERATOR__OPERATORS=(${INIT_OPERATORS}); }' \
        > "${TESTDIR}/init-lib/operator.lib.sh"
    # shellcheck disable=SC2016
    printf '%s\n' "source '${ROOT}/src/usr/local/lib/ai-tools/path-order.lib.sh'" \
        'ai_tools_path_order__repoint_user() {' \
        '    case "$1" in moved) printf "repointed\t/home/moved/.bashrc\n" ;; short) printf "failed\t/home/short/%s\n" .bashrc .bash_profile ;; esac; }' \
        'ai_tools_path_order__find_stale_operators() { local user; for user in "$@"; do case "${user}" in' \
        '    former|unreadable|former-link|unreadable-link|short) printf "%s\t%s\t/home/%s/.bashrc\n" "${user}" "${user}" "${user}" ;; esac; done; }' \
        > "${TESTDIR}/init-lib/path-order.lib.sh"
    init_script="${init_step//"/usr/local/lib/ai-tools/conf.lib.sh"/"${TESTDIR}/init-lib/conf.lib.sh"}"
    init_script="${init_script//". /usr/local/lib/ai-tools/path-order.lib.sh"/". ${TESTDIR}/init-lib/path-order.lib.sh"}"
    init_script="${init_script//"/usr/local/lib/ai-tools/operator.lib.sh"/"${TESTDIR}/init-lib/operator.lib.sh"}"
    if [[ "${init_script}" != *"ai_tools_path_order__find_stale_operators"*"_at_repointed"* || "${init_script}" == *". /usr/local/"* ]]; then
        fail "the base %post's PATH-ordering step was not found, or still loads a host library"
    else
        init_out="$(INIT_OPERATORS="moved short former unreadable former-link unreadable-link settled" _at_toolchain=0 _at_operator=0 \
            sh -c "${init_script}"$'\n'"${steps}" 2>&1 || true)"
        init_expected="ai-tools-base: the PATH ordering line now sources /usr/local/lib/ai-tools/path-order.sh in:
  /home/moved/.bashrc
ai-tools-base: steps this host still needs:
  atr admin operators add short # writing /home/short/.bashrc and /home/short/.bash_profile failed -- its PATH ordering line was not updated, fix the cause first
  atr admin operators add former # its PATH ordering line still names the previous fragment
  atr admin operators add unreadable # /home/unreadable/.bashrc could not be read -- its PATH ordering line was not checked
  edit the target of /home/former-link/.bashrc # a symbolic link -- in its PATH ordering line, replace path-dedup.sh with path-order.sh
  restore the target of /home/unreadable-link/.bashrc, or remove the link # could not read its target to check PATH ordering"
        if [[ "${init_out}" == "${init_expected}" ]]; then
            pass "the base %post names each operator whose PATH ordering is not settled once, with the step that ends it"
        else
            fail "the base %post's PATH-ordering steps: ${init_out//$'\n'/ | }"
        fi
        init_out="$(INIT_OPERATORS="settled" _at_toolchain=0 _at_operator=0 sh -c "${init_script}"$'\n'"${steps}" 2>&1 || true)"
        if [[ -z "${init_out}" ]]; then
            pass "a host whose operators are all settled prints no PATH-ordering line (control)"
        else
            fail "a settled host: ${init_out//$'\n'/ | }"
        fi
    fi
    # A kept file is the transaction file trigger's to name, so no package's scriptlet reads a .rpmnew or the state
    # the check reads. The reader runs over a control holding each form first.
    #
    # list_kept_file_probes <text>: print each code line that reads a parked copy, an unmigrated list or registry,
    # or an ask entry a kept file lacks, and each claude-code trigger on another package.
    list_kept_file_probes() {
        grep -nE '\.rpmnew|find_unmigrated_items|list_unmigrated_registries|find_ask_gaps|^%triggerin -n ai-tools-agents' <<< "$1" \
            | grep -vE '^[0-9]+:[[:space:]]*#' || true
    }
    probe_control=$'if [ -f /etc/x.rpmnew ]; then\nai_tools_conf__find_unmigrated_items x\nai_tools_operator__list_unmigrated_registries\n'
    probe_control+=$'ai_tools_settings_merge__find_ask_gaps x\n%triggerin -n ai-tools-agents-a -- b\n# a .rpmnew in a comment\n'
    probes="$(list_kept_file_probes "$(sed '/^%changelog/,$d' <<< "${parsed}")")"
    if [[ "$(list_kept_file_probes "${probe_control}" | grep -c .)" != 5 ]]; then
        fail "control: the reader does not flag each kept-file probe, so the check below cannot fail"
    elif [[ -z "${probes}" ]]; then
        pass "no package's scriptlet names a kept file of its own (the reader flags each probe on a control)"
    else
        fail "a scriptlet still reads a kept file's state: ${probes//$'\n'/; }"
    fi
fi

section "each agent package's %post holds one contract with the relabel helper (unit)"

if [[ -z "${parsed:-}" ]]; then
    note "the agents' %post" "rpmspec is absent on this host; the scriptlets were not run"
else
    mktestdir
    # Each body runs as RPM ships it, with the host's trees moved into the testdir, the libraries at a directory
    # that does not exist, so the asset links stay out of the case, and the two helpers stubs run through bash, since
    # the testdir may sit on a noexec mount.
    AGENT_CALLS="${TESTDIR}/agent-calls" AGENT_TREE="${TESTDIR}/agent-tree"
    # shellcheck disable=SC2016  # the stubs' own expansions
    printf '%s\n' 'echo "relabel reuse=${AI_TOOLS_ENTRYPOINT_PIN_REUSE:-unset}" >> "${AGENT_CALLS}"; exit "${RELABEL_STATUS}"' \
        > "${TESTDIR}/relabel-stub.sh"
    # shellcheck disable=SC2016
    printf '%s\n' 'echo "admin $*" >> "${AGENT_CALLS}"; exit "${RECONCILE_STATUS}"' > "${TESTDIR}/agent-admin-stub.sh"
    # run_agent_post <package> <relabel status> <reconcile status> [<library directory> <setup function>]: run
    # the package's %post, its output in agent_out, its exit in agent_status and the helpers it called in agent_calls.
    # The setup runs over the tree after it is emptied; without a library directory the asset steps do not run. Fails
    # without a run on a leftover host path.
    run_agent_post() {
        local body leftover library_dir="${4:-${TESTDIR}/absent-library}" setup_function="${5:-:}"
        body="$(awk -v header="%post -n $1" '$0 == header {open=1; next} /^%[a-z]/{open=0} open' <<< "${parsed}")"
        body="${body//"-x /usr/local/libexec/ai-tools/ai-tools-relabel-agent"/"-r ${TESTDIR}/relabel-stub.sh"}"
        body="${body//"/usr/local/libexec/ai-tools/ai-tools-relabel-agent"/"bash ${TESTDIR}/relabel-stub.sh"}"
        body="${body//"/usr/local/libexec/ai-tools/ai-tools-admin"/"bash ${TESTDIR}/agent-admin-stub.sh"}"
        body="${body//"/usr/local/lib/ai-tools"/"${library_dir}"}"
        body="${body//"/opt/ai-tools"/"${AGENT_TREE}"}"
        body="${body//"/etc/codex"/"${AGENT_TREE}/etc-codex"}"
        body="${body//"/usr/share/ai-tools"/"${AGENT_TREE}/share"}"
        leftover="$(grep -vE '^[[:space:]]*#' <<< "${body}" | sed "s#${TESTDIR}##g" | grep -E '/(usr/local|opt|etc)/' || true)"
        [[ -n "${body}" && -z "${leftover}" ]] || { agent_out="not run: ${leftover:-no %post}" agent_status=-1 agent_calls=""; return; }
        rm -rf "${AGENT_TREE}"; mkdir -p "${AGENT_TREE}/.codex" "${AGENT_TREE}/.claude"; : > "${AGENT_CALLS}"
        "${setup_function}"
        agent_status=0
        agent_out="$(RELABEL_STATUS="$2" RECONCILE_STATUS="$3" AGENT_CALLS="${AGENT_CALLS}" sh -c "${body}" 2>&1)" || agent_status=$?
        agent_calls="$(cat "${AGENT_CALLS}")"
    }
    for package in ai-tools-agents-claude-code-restricted ai-tools-agents-codex-restricted; do
        run_agent_post "${package}" 0 0
        if [[ "${agent_status}" == 0 && -z "${agent_out}" && "${agent_calls}" == $'relabel reuse=1\nadmin assets reconcile' ]]; then
            pass "${package}: asks for the pin reuse, runs the assets reconcile after the relabel, and exits 0 without a line"
        else
            fail "${package}: exit ${agent_status}, calls [${agent_calls//$'\n'/; }], printed [${agent_out//$'\n'/ | }]"
        fi
        run_agent_post "${package}" 1 0
        expected="${package}: could not complete agent verification or labelling -- see: journalctl -t ai-tools-relabel-agent _UID=0"
        expected+=$'\n'"${package}: fix the reported problem, then run: atr admin system entrypoints relabel"
        if [[ "${agent_status}" == 1 && "${agent_out}" == "${expected}" && "${agent_calls}" == *"admin assets reconcile" ]]; then
            pass "${package}: a failed relabel prints the shared wording, the reconcile still runs, and the exit is the relabel's"
        else
            fail "${package}: a failed relabel exits ${agent_status}, calls [${agent_calls//$'\n'/; }], printed [${agent_out//$'\n'/ | }]"
        fi
        run_agent_post "${package}" 0 5
        if [[ "${agent_status}" == 0 && "${agent_calls}" == *"admin assets reconcile" ]]; then
            pass "${package}: a reconcile that fails leaves the exit at the relabel's 0"
        else
            fail "${package}: a failed reconcile exits ${agent_status}, calls [${agent_calls//$'\n'/; }]"
        fi
    done

    # codex's %post links the shared skills at /etc/codex/skills, over the checkout's library, reached
    # through a directory of the testdir. It prints a line where it places the link or meets one of the host's, and none
    # over the link an earlier transaction placed.
    ln -s "${ROOT}/src/usr/local/lib/ai-tools" "${TESTDIR}/library"
    codex_skills_path="${AGENT_TREE}/etc-codex/skills"
    create_codex_skills_fixture() { mkdir -p "${AGENT_TREE}/skills/ai-tools-one" "${AGENT_TREE}/etc-codex"; }
    create_codex_shared_link_fixture() { create_codex_skills_fixture; ln -s "${AGENT_TREE}/skills" "${codex_skills_path}"; }
    create_codex_host_link_fixture() { create_codex_skills_fixture; mkdir -p "${AGENT_TREE}/host-skills"; ln -s "${AGENT_TREE}/host-skills" "${codex_skills_path}"; }
    # assert_codex_skills_link <what> <setup function> <link target> <output>: run the %post over the seeded tree
    # and hold its exit, the link's target and everything it printed.
    assert_codex_skills_link() {
        local actual_link_target
        run_agent_post ai-tools-agents-codex-restricted 0 0 "${TESTDIR}/library" "$2"
        actual_link_target="$(readlink -- "${codex_skills_path}" 2>/dev/null || echo none)"
        if [[ "${agent_status}" == 0 && "${actual_link_target}" == "$3" && "${agent_out}" == "$4" ]]; then
            pass "$1"
        else
            fail "$1: exit ${agent_status}, link to ${actual_link_target}, printed [${agent_out//$'\n'/ | }]"
        fi
    }
    assert_codex_skills_link "codex's %post places the skills link and prints one line naming it" create_codex_skills_fixture \
        "${AGENT_TREE}/skills" "ai-tools: ${codex_skills_path} linked -> ${AGENT_TREE}/skills"
    assert_codex_skills_link "codex's %post prints no line over a skills link that did not change" create_codex_shared_link_fixture \
        "${AGENT_TREE}/skills" ""
    assert_codex_skills_link "codex's %post keeps a skills link of the host's and prints one line naming it" \
        create_codex_host_link_fixture "${AGENT_TREE}/host-skills" \
        "ai-tools: kept ${codex_skills_path} -> ${AGENT_TREE}/host-skills -- the host's existing link takes precedence"
fi

section "each agent package's %preun ends every session ahead of its removal (unit)"

if [[ -z "${parsed:-}" ]]; then
    note "the agents' %preun" "rpmspec is absent on this host; the scriptlets were not run"
else
    # Each body runs as RPM ships it, moved into the testdir as the %post's are. The stop stub records
    # whether the launcher link still stands, since the link is what the erase removes last, and exits as the case says.
    # shellcheck disable=SC2016  # the stubs' own expansions
    printf '%s\n' 'echo "stop $* link=$([ -L "${AGENT_LINK}" ] && echo present || echo gone)" >> "${AGENT_CALLS}"' \
        'exit "${STOP_STATUS}"' > "${TESTDIR}/stop-stub.sh"
    # shellcheck disable=SC2016
    printf '%s\n' 'echo "relabel $*" >> "${AGENT_CALLS}"' > "${TESTDIR}/relabel-remove-stub.sh"
    # run_agent_preun <package> <launcher> <$1 of the scriptlet> <stop status, or absent>: run the package's %preun, its
    # output in agent_out, its exit in agent_status, the helpers it called in agent_calls and the launcher link's state
    # after it in agent_link. Fails without a run on a leftover host path; the P6P3 line names the helper's path in its
    # text, so it is read apart.
    run_agent_preun() {
        local body leftover stop_stub="${TESTDIR}/stop-stub.sh"
        [[ "$4" == absent ]] && stop_stub="${TESTDIR}/absent-stop"
        body="$(awk -v header="%preun -n $1" '$0 == header {open=1; next} /^%[a-z]/{open=0} open' <<< "${parsed}")"
        body="${body//"-x /usr/local/libexec/ai-tools/ai-tools-stop"/"-r ${stop_stub}"}"
        body="${body//"/usr/local/libexec/ai-tools/ai-tools-stop --yes"/"bash ${stop_stub} --yes"}"
        body="${body//"-x /usr/local/libexec/ai-tools/ai-tools-relabel-agent"/"-r ${TESTDIR}/relabel-remove-stub.sh"}"
        body="${body//"/usr/local/libexec/ai-tools/ai-tools-relabel-agent"/"bash ${TESTDIR}/relabel-remove-stub.sh"}"
        body="${body//"/usr/local/lib/ai-tools"/"${TESTDIR}/absent-library"}"
        body="${body//"/opt/ai-tools"/"${AGENT_TREE}"}"
        body="${body//"/etc/codex"/"${AGENT_TREE}/etc-codex"}"
        body="${body//"/usr/share/ai-tools"/"${AGENT_TREE}/share"}"
        leftover="$(grep -vE "^[[:space:]]*(#|printf 'MSG-P6P3)" <<< "${body}" | sed "s#${TESTDIR}##g" | grep -E '/(usr/local|opt|etc)/' || true)"
        [[ -n "${body}" && -z "${leftover}" ]] || { agent_out="not run: ${leftover:-no %preun}" agent_status=-1 agent_calls="" agent_link=""; return; }
        rm -rf "${AGENT_TREE}"; mkdir -p "${AGENT_TREE}/bin"; ln -s /nonexistent "${AGENT_TREE}/bin/$2"; : > "${AGENT_CALLS}"
        agent_status=0
        agent_out="$(STOP_STATUS="$4" AGENT_CALLS="${AGENT_CALLS}" AGENT_LINK="${AGENT_TREE}/bin/$2" \
            sh -c "${body}" scriptlet "$3" 2>&1)" || agent_status=$?
        agent_calls="$(cat "${AGENT_CALLS}")"
        agent_link="$([[ -L "${AGENT_TREE}/bin/$2" ]] && echo present || echo gone)"
    }
    # expect_agent_preun <what> <calls> <link> <output line>...: judge the last run, which exits 0 whatever the stop
    # did.
    expect_agent_preun() {
        local what="$1" calls="$2" link="$3" expected; shift 3
        expected="$(printf '%s\n' "$@")"
        if [[ "${agent_status}" == 0 && "${agent_calls}" == "${calls}" && "${agent_link}" == "${link}" && "${agent_out}" == "${expected}" ]]; then
            pass "${what}"
        else
            fail "${what}: exit ${agent_status}, link ${agent_link}, calls [${agent_calls//$'\n'/; }], printed [${agent_out//$'\n'/ | }]"
        fi
    }
    for row in "ai-tools-agents-claude-code-restricted claude claude-code" "ai-tools-agents-codex-restricted codex codex"; do
        read -r package launcher agent <<< "${row}"
        lead="${package}: stopping all agent sessions on this host, across all agents and operators"
        run_agent_preun "${package}" "${launcher}" 0 0
        expect_agent_preun "${package}: an erase ends every session with --yes, ahead of the removal" \
            $'stop --yes link=present\n'"relabel --remove ${agent}" gone "${lead}"
        run_agent_preun "${package}" "${launcher}" 1 0
        expect_agent_preun "${package}: control: an upgrade does not stop a session or remove a path" "" present ""
        run_agent_preun "${package}" "${launcher}" 0 1
        expect_agent_preun "${package}: a stop that exits 1 is one warning naming the status, and the removal goes on" \
            $'stop --yes link=present\n'"relabel --remove ${agent}" gone "${lead}" MSG-R6U3 \
            "${package}: WARNING: ai-tools-stop exited with status 1. Sessions may still be running. Removal will continue."
        run_agent_preun "${package}" "${launcher}" 0 absent
        expect_agent_preun "${package}: a stop helper that is not there is one warning, and the removal goes on" \
            "relabel --remove ${agent}" gone "${lead}" MSG-P6P3 \
            "${package}: WARNING: /usr/local/libexec/ai-tools/ai-tools-stop is unavailable. Sessions may still be running. Removal will continue."
    done
fi

section "a scriptlet that seeds or withdraws an asset asks for the changes-only report first (unit)"

# Base's %post and the typesafe package's seed one pristine root in one transaction (shipped-assets.rule.md). The seeder
# and the withdrawal are read off each section's command lines, and the report has to be asked for ahead of the call.
reporting=0 verbose=""
for sec in "${sections[@]}"; do
    while IFS= read -r line; do
        [[ "${line}" == *'seed_assets_locked "$'* || "${line}" == *'withdraw_asset_locked /'* ]] || continue
        if [[ "${line}" == *'; ai_tools_managed_assets__report_changes_only; '*'_locked '* ]]; then reporting=$(( reporting + 1 ))
        else verbose+="${sec%%$'\n'*}; "; fi
    done < <(grep -vE '^[[:space:]]*#' <<< "${sec}" || true)
done
if (( reporting > 0 )) && [[ -z "${verbose}" ]]; then
    pass "every scriptlet that seeds or withdraws an asset (${reporting}) reports the changes alone"
else
    fail "scriptlets that seed or withdraw an asset without the changes-only report: ${verbose:-none was found, so the parser or the spec changed shape}"
fi

section "the transaction file trigger of ai-tools-base prints one upgrade note (unit)"

if [[ -z "${parsed:-}" ]]; then
    note "the upgrade note" "rpmspec is absent on this host; the trigger was not run"
else
    # The trigger's body as RPM ships it. It names two host paths, the helper and the library directory: the helper
    # becomes a stub run through bash, since the testdir may sit on a noexec mount, and the directory the checkout's.
    # A body that still names a path under /usr/local after that is not run, since it would reach the host's own files.
    note_body="$(awk '/^%transfiletriggerin -n ai-tools-base -p \/usr\/bin\/bash -- \/usr\/local\/lib\/ai-tools /{open=1; next}
                      /^%[a-z]/{open=0} open' <<< "${parsed}")"
    NOTE_STUB="${TESTDIR}/admin-stub.sh" NOTE_STREAM="${TESTDIR}/stream" NOTE_CALLS="${TESTDIR}/calls"
    # shellcheck disable=SC2016  # the stub's own expansions
    printf '%s\n' 'printf "%s\n" "$*" >> "${NOTE_CALLS}"' \
        'if [[ "$*" == "system layout reconcile --without-rpm" ]]; then echo "a layout line"; exit 0; fi' \
        'cat -- "${NOTE_STREAM}"; echo "a refusal on stderr" >&2; exit "${NOTE_STATUS}"' > "${NOTE_STUB}"
    # rewrite_note_body <helper command> <library directory>: print the body with the two host paths replaced.
    rewrite_note_body() {
        local rewritten="${note_body//"/usr/local/libexec/ai-tools/ai-tools-admin"/"$1"}"
        printf '%s\n' "${rewritten//"/usr/local/lib/ai-tools/"/"$2/"}"
    }
    note_script="$(rewrite_note_body "bash ${NOTE_STUB}" "${ROOT}/src/usr/local/lib/ai-tools")"
    note_leftover="$(grep -vE '^[[:space:]]*#' <<< "${note_script}" | sed "s#${ROOT}/src/usr/local##g" | grep -F '/usr/local' || true)"

    # run_note <status> [<body>]: run the body over NOTE_STREAM with the check exiting <status>, its output in note_out.
    run_note() {
        : > "${NOTE_CALLS}"
        note_out="$(NOTE_STATUS="$1" NOTE_STREAM="${NOTE_STREAM}" NOTE_CALLS="${NOTE_CALLS}" \
            bash -c "${2:-${note_script}}" 2>&1 <<< "/etc/ai-tools/operator.conf")" || note_out+=$'\n'"(exit $?)"
    }
    # write_note_stream <severity>[:<finding>] <subject> [<severity>[:<finding>] <subject>]...: write NOTE_STREAM
    # through the checkout's own writer, one row per pair, so the trigger reads the encoding the helper prints.
    # The finding is `fixture` where a pair does not name one.
    write_note_stream() {
        bash -c 'source "$1"; shift; ai_tools_records_base__begin_report
                 while (( $# )); do
                     finding="${1#*:}"; [[ "$1" == *:* ]] || finding=fixture
                     ai_tools_records_tsv__write_record "" TEST-ROW "${1%%:*}" "${finding}" file "" "" "$2" "a detail"; shift 2
                 done' _ "${ROOT}/src/usr/local/lib/ai-tools/records-tsv.lib.sh" "$@" > "${NOTE_STREAM}"
    }
    # expect_note <what> <line>...: pass when the run printed the layout line, then exactly the lines given.
    expect_note() {
        local what="$1" expected="ai-tools layout (files placed): a layout line" line; shift
        for line in "$@"; do expected+=$'\n'"${line}"; done
        if [[ "${note_out}" == "${expected}" ]]; then pass "${what}"; else fail "${what}: printed [${note_out//$'\n'/ | }]"; fi
    }
    note_command="atr admin system post-upgrade"
    note_incomplete="ai-tools: the post-upgrade check did not complete -- run: ${note_command}"
    settings=/opt/ai-tools/.claude/settings.json operator_conf=/etc/ai-tools/operator.conf

    if [[ -z "${note_body}" || -n "${note_leftover}" ]]; then
        fail "the trigger was not found in the form this file reads, or keeps a host path: ${note_leftover:-no body}"
    else
        : > "${NOTE_STREAM}"; run_note 0
        expect_note "exit 0: the layout lines alone, no note"
        if [[ "$(cat "${NOTE_CALLS}")" == $'system layout reconcile --without-rpm\nsystem post-upgrade --check --format tsv' ]]; then
            pass "the check runs once, after the layout reconcile, as system post-upgrade --check --format tsv"
        else
            fail "the trigger's calls: $(tr '\n' ';' < "${NOTE_CALLS}")"
        fi

        write_note_stream attention "${operator_conf}" attention "${settings}" attention "${settings}"
        run_note 4
        expect_note "exit 4: one line naming the command and each subject once" \
            "ai-tools: left to review after this transaction: ${operator_conf}, ${settings} -- run: ${note_command}"

        write_note_stream attention "${operator_conf}" unreadable "${settings}" unreadable "${settings}"
        run_note 5
        expect_note "exit 5: the line names the subject the check could not assess once, and no other row's" \
            "ai-tools: could not check ${settings} -- for the reason, run: ${note_command}"

        # Every other outcome is the one line that says the check did not complete.
        write_note_stream attention "${operator_conf}"
        for status in 1 2 124; do
            run_note "${status}"
            expect_note "exit ${status} prints that the check did not complete, whatever the stream holds" "${note_incomplete}"
        done
        run_note 4 "$(rewrite_note_body "${TESTDIR}/absent-helper" "${ROOT}/src/usr/local/lib/ai-tools")"
        if [[ "$(grep -cxF "${note_incomplete}" <<< "${note_out}")" == 1 && "${note_out}" != *"to review"* ]]; then
            pass "a helper that is not there prints that the check did not complete"
        else
            fail "a missing helper: printed [${note_out//$'\n'/ | }]"
        fi
        run_note 4 "$(rewrite_note_body "bash ${NOTE_STUB}" "${TESTDIR}/absent-library")"
        expect_note "a records library that does not load prints that the check did not complete" "${note_incomplete}"

        write_note_stream unreadable "${settings}" attention "${operator_conf}"
        header="$(head -n 1 "${NOTE_STREAM}")" row="$(tail -n 1 "${NOTE_STREAM}")"
        printf '%s\n' "${header}" "${row}" > "${NOTE_STREAM}"; run_note 4
        expect_note "control: the header and one row written apart read as a stream" \
            "ai-tools: left to review after this transaction: ${operator_conf} -- run: ${note_command}"
        run_note 5; expect_note "exit 5 without an unreadable row prints that the check did not complete" "${note_incomplete}"
        printf '%s\n' "${header}" > "${NOTE_STREAM}"; run_note 4
        expect_note "exit 4 without a finding row prints that the check did not complete" "${note_incomplete}"
        : > "${NOTE_STREAM}"; run_note 4
        expect_note "exit 4 with an empty stream prints that the check did not complete" "${note_incomplete}"
        printf '%s\n' "${row}" > "${NOTE_STREAM}"; run_note 4
        expect_note "a stream without its header prints that the check did not complete" "${note_incomplete}"
        printf '%s\n' "${header}" "${row}" "${row%$'\t'*}" > "${NOTE_STREAM}"; run_note 4
        expect_note "a row short of a field after a whole one prints that the check did not complete" "${note_incomplete}"
        printf '%s\n' "${header}" "${row}" "${row}\\q" > "${NOTE_STREAM}"; run_note 4
        expect_note "a field that does not decode prints that the check did not complete" "${note_incomplete}"

        # The sandbox account can choose the name of an entry in an agent's configuration directory.
        hostile="/opt/ai-tools/.claude/a"$'\n'"b"$'\e'"[31mc.rpmnew"
        write_note_stream attention "${hostile}" attention "${hostile}"; run_note 4
        expect_note "a name holding a line feed and an escape sequence prints once, on the one line, escaped" \
            "ai-tools: left to review after this transaction: /opt/ai-tools/.claude/a\\nb\\x1b[31mc.rpmnew -- run: ${note_command}"
        rows=() names=""
        for number in 1 2 3 4 5 6 7 8; do rows+=(attention "/etc/ai-tools/${number}.conf"); names+=", /etc/ai-tools/${number}.conf"; done
        write_note_stream "${rows[@]}"; run_note 4
        expect_note "as many subjects as the bound are all named" \
            "ai-tools: left to review after this transaction: ${names#, } -- run: ${note_command}"
        write_note_stream "${rows[@]}" attention /etc/ai-tools/9.conf attention /etc/ai-tools/10.conf; run_note 4
        expect_note "more subjects than the bound print the first eight and the count of the rest" \
            "ai-tools: left to review after this transaction: ${names#, } and 2 more -- run: ${note_command}"

        # The stream lists the copies another account wrote ahead of the kept files. The note names the kept files
        # first, each once and in the stream's order, so names that account chose fill the end of the line alone. Two
        # kept files after more untrusted ones than the bound tell this order from moving the last subject first.
        rows=() names=""
        for number in 1 2 3 4 5 6 7 8 9; do
            rows+=(attention:copy-untrusted "/opt/ai-tools/.claude/${number}.rpmnew")
            (( number > 6 )) || names+=", /opt/ai-tools/.claude/${number}.rpmnew"
        done
        write_note_stream "${rows[@]}" attention:rule-missing "${settings}" attention:value-differs "${operator_conf}" \
            attention:hook-missing "${settings}"
        run_note 4
        expect_note "kept files listed after nine untrusted copies are named first, once each, and the rest counted" \
            "ai-tools: left to review after this transaction: ${settings}, ${operator_conf}${names} and 3 more -- run: ${note_command}"
        write_note_stream "${rows[@]}" unreadable:error "${settings}"; run_note 5
        expect_note "control: exit 5 names the subject it could not assess alone, beside untrusted copies" \
            "ai-tools: could not check ${settings} -- for the reason, run: ${note_command}"
    fi
fi

finish
