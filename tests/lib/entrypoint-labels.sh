#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/lib/entrypoint-labels.sh
# The entrypoint-label check integration/handback.sh makes on a host and unit/entrypoint-labels.sh drives over fixtures.
# Sourced after the harness; the caller has loaded relabel.lib.sh, whose readers it asks.

# report_entrypoint_labels: hold the entrypoint of every enabled agent to ai_tools_exec_t, in the file-context database
# and on the file, with one result for each path: the one the agent's launcher resolves to first, then every other its
# manifest's patterns find, a second name of that file or a copy in a version directory the updater kept. It reads
# the enabled set and not ready_launchers, which leaves out the agent whose entrypoint lacks the label. A launcher
# that does not resolve is a failure beside an installed copy, which is checked all the same, and a skip where none is
# installed.
report_entrypoint_labels() {
    local agent launched pattern discovered path which mapped live verdict reason seen=0 walked
    local -a patterns=() files=()
    while IFS=$'\t' read -r agent _; do
        [[ -n "${agent}" ]] || continue
        seen=$(( seen + 1 )) walked=1 files=()
        launched="$(ai_tools_relabel__resolve_agent_entrypoint_path "${agent}" 2>/dev/null || true)"
        [[ -z "${launched}" ]] || files=("${launched}")
        _ai_tools_relabel__read_entrypoint_patterns "${agent}" patterns
        if (( ${#patterns[@]} == 0 )); then
            fail "${agent}: its manifest declares no entrypoint pattern the relabel accepts, so no installed copy is looked for"
            walked=0
        fi
        for pattern in "${patterns[@]}"; do
            if ! discovered="$(_ai_tools_relabel__find_entrypoint_paths "${pattern}")"; then
                fail "${agent}: the walk for ${pattern} did not complete, so an installed copy may be unchecked"
                walked=0
            fi
            while IFS= read -r path; do
                [[ -z "${path}" ]] || is_listed "${path}" "${files[@]}" || files+=("${path}")
            done <<<"${discovered}"
        done
        if [[ -z "${launched}" ]] && (( ${#files[@]} > 0 )); then
            fail "${agent}: its launcher does not resolve to an entrypoint, with ${files[*]} installed -- no session of it starts. Fix: sudo ai-tools-admin system bootstrap"
        elif [[ -z "${launched}" ]] && (( walked )); then
            skip "${agent} entrypoint label" "not provisioned: its launcher does not resolve and no copy of its entrypoint is installed -- run: sudo ai-tools-admin system bootstrap"
        fi
        for path in "${files[@]}"; do
            which="an installed entrypoint"
            [[ "${path}" != "${launched}" ]] || which="the launched entrypoint"
            mapped="$(_ai_tools_relabel__read_mapped_type "${path}" || true)"
            live="$(_ai_tools_relabel__read_live_type "${path}" || true)"
            if [[ "${mapped}" != ai_tools_exec_t ]]; then
                fail "${agent}: the file-context database maps ${which} ${path} to '${mapped:-unread}', not to ai_tools_exec_t. Fix: sudo ai-tools-admin system entrypoints relabel"
            elif [[ "${live}" != ai_tools_exec_t ]]; then
                fail "${agent}: ${which} ${path} is '${live:-unread}', not ai_tools_exec_t -- a launch from it is refused. Fix: sudo ai-tools-admin system entrypoints relabel"
            else
                pass "${agent}: ${which} is labelled ai_tools_exec_t (${path})"
            fi
        done
    done < <(ai_tools_providers__list_enabled_agents 2>/dev/null)
    (( seen == 0 )) || return 0
    IFS=$'\t' read -r verdict reason <<<"$(ai_tools_providers__evaluate_empty_agents 2>/dev/null || true)"
    if [[ "${verdict}" == none ]]; then
        skip "entrypoint labels" "no agent is enabled on this host: ${reason}"
    else
        fail "the enabled agents could not be read, so no entrypoint label is checked: ${reason:-the library gave no verdict}"
    fi
}
