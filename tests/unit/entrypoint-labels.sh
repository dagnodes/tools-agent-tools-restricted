#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/entrypoint-labels.sh
# Unit test of the entrypoint-label check integration/handback.sh makes on a host (tests/lib/entrypoint-labels.sh).
#
# A host whose install is healthy shows one of its outcomes, so the others are driven here: a broken launcher beside
# a healthy agent, a kept copy on another type, an agent that is not provisioned, a walk that did not complete, and each
# reading of an empty enabled set. The library's readers are shell functions over a table the case sets, so the file
# needs neither root nor SELinux, and each case is held to the whole of what the check prints.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/entrypoint-labels.sh"

section "every enabled agent's entrypoint is held to the entry type (unit)"

# A case's state: the enabled agents, the file each launcher resolves to, the files each agent's pattern finds,
# and the live and the mapped type of a file where it is not the entry type.
declare -A STUB_LAUNCHED=() STUB_FOUND=() STUB_LIVE=() STUB_MAPPED=()
STUB_AGENTS="" STUB_EMPTY="" STUB_FAILED_WALK="" STUB_UNDECLARED=""
ai_tools_providers__list_enabled_agents() { local name; for name in ${STUB_AGENTS}; do printf '%s\tpkg\t%s\n' "${name}" "${name}"; done; }
ai_tools_providers__evaluate_empty_agents() { printf '%b\n' "${STUB_EMPTY}"; }
ai_tools_relabel__resolve_agent_entrypoint_path() { [[ -n "${STUB_LAUNCHED[$1]:-}" ]] && printf '%s\n' "${STUB_LAUNCHED[$1]}"; }
_ai_tools_relabel__read_entrypoint_patterns() {
    local -n _stub_patterns="$2"
    _stub_patterns=("$1")
    [[ "$1" != "${STUB_UNDECLARED}" ]] || _stub_patterns=()
}
_ai_tools_relabel__find_entrypoint_paths() {
    local file
    for file in ${STUB_FOUND[$1]:-}; do printf '%s\n' "${file}"; done
    [[ "$1" != "${STUB_FAILED_WALK}" ]]
}
_ai_tools_relabel__read_mapped_type() { printf '%s\n' "${STUB_MAPPED[$1]:-ai_tools_exec_t}"; }
_ai_tools_relabel__read_live_type() { printf '%s\n' "${STUB_LIVE[$1]:-ai_tools_exec_t}"; }

# reset_host: two agents, each launched from its v2 file, acme with a copy kept in v1.
reset_host() {
    STUB_AGENTS="acme beta" STUB_EMPTY="" STUB_FAILED_WALK="" STUB_UNDECLARED="" STUB_LIVE=() STUB_MAPPED=()
    STUB_LAUNCHED=([acme]=/v2/acme [beta]=/v2/beta)
    STUB_FOUND=([acme]="/v1/acme /v2/acme" [beta]="/v2/beta")
}
# expect_report <what> <line>...: PASS where the check prints exactly these results, each
# `<word> <text up to " -- ", "(" or ". Fix">`, in this order.
expect_report() {
    local what="$1" got want
    shift
    want="$(printf '%s\n' "$@")"
    # The check runs in this subshell, so its result words are read uncoloured whatever this run prints.
    got="$(_C_PASS="" _C_FAIL="" _C_SKIP="" _C_OFF=""; report_entrypoint_labels 2>&1 | sed -E 's/^ +//; s/  +/ /g; s/ -- .*//; s/\. Fix.*//; s/ +$//')"
    if [[ "${got}" == "${want}" ]]; then pass "${what}"; else fail "${what}: printed ${got}"; fi
}

reset_host
expect_report "each agent's launched file is checked first, then the copy a kept version holds (control)" \
    "PASS acme: the launched entrypoint is labelled ai_tools_exec_t (/v2/acme)" \
    "PASS acme: an installed entrypoint is labelled ai_tools_exec_t (/v1/acme)" \
    "PASS beta: the launched entrypoint is labelled ai_tools_exec_t (/v2/beta)"

reset_host; STUB_LAUNCHED[beta]=""
expect_report "a launcher that does not resolve beside an installed copy fails, and the copy is still checked" \
    "PASS acme: the launched entrypoint is labelled ai_tools_exec_t (/v2/acme)" \
    "PASS acme: an installed entrypoint is labelled ai_tools_exec_t (/v1/acme)" \
    "FAIL beta: its launcher does not resolve to an entrypoint, with /v2/beta installed" \
    "PASS beta: an installed entrypoint is labelled ai_tools_exec_t (/v2/beta)"

reset_host; STUB_LIVE[/v1/acme]=lib_t
expect_report "a kept copy on another type fails beside a launched file that carries the entry type" \
    "PASS acme: the launched entrypoint is labelled ai_tools_exec_t (/v2/acme)" \
    "FAIL acme: an installed entrypoint /v1/acme is 'lib_t', not ai_tools_exec_t" \
    "PASS beta: the launched entrypoint is labelled ai_tools_exec_t (/v2/beta)"

reset_host; STUB_MAPPED[/v2/beta]=lib_t
expect_report "a file no rule maps to the entry type fails, whatever its label reads" \
    "PASS acme: the launched entrypoint is labelled ai_tools_exec_t (/v2/acme)" \
    "PASS acme: an installed entrypoint is labelled ai_tools_exec_t (/v1/acme)" \
    "FAIL beta: the file-context database maps the launched entrypoint /v2/beta to 'lib_t', not to ai_tools_exec_t"

reset_host; STUB_LAUNCHED[beta]="" STUB_FOUND[beta]=""
expect_report "an agent with no launcher and no installed copy is a skip that names it" \
    "PASS acme: the launched entrypoint is labelled ai_tools_exec_t (/v2/acme)" \
    "PASS acme: an installed entrypoint is labelled ai_tools_exec_t (/v1/acme)" \
    "SKIP beta entrypoint label (not provisioned: its launcher does not resolve and no copy of its entrypoint is installed"

reset_host; STUB_AGENTS="beta" STUB_LAUNCHED[beta]="" STUB_FOUND[beta]="" STUB_FAILED_WALK=beta
expect_report "a walk that did not complete is a failure and not an agent without a copy" \
    "FAIL beta: the walk for beta did not complete, so an installed copy may be unchecked"

reset_host; STUB_AGENTS="beta" STUB_LAUNCHED[beta]="" STUB_UNDECLARED=beta
expect_report "a manifest without a usable pattern is a failure and not an agent without a copy" \
    "FAIL beta: its manifest declares no entrypoint pattern the relabel accepts, so no installed copy is looked for"

reset_host; STUB_AGENTS="" STUB_EMPTY='none\tAI_TOOLS_AGENTS is empty'
expect_report "an enabled set the operator left empty is a skip" \
    "SKIP entrypoint labels (no agent is enabled on this host: AI_TOOLS_AGENTS is empty)"
STUB_EMPTY='fault\toperator.conf failed the trust check'
expect_report "an enabled set the library could not read is a failure with its reason" \
    "FAIL the enabled agents could not be read, so no entrypoint label is checked: operator.conf failed the trust check"
STUB_EMPTY=''
expect_report "an empty set without a verdict is a failure" \
    "FAIL the enabled agents could not be read, so no entrypoint label is checked: the library gave no verdict"

finish
