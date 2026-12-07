#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/session-env.sh
# Unit test for the per-agent session pins under session-env.d (providers.rule.md, "The session-env.d seam"). A pins
# file is sourced by ai-tools-run into EVERY session of the account while its agent is enabled -- a session of every
# other agent included -- which is what lets an agent started from inside another agent's session find its state
# directory, and what makes the file's content a disclosure question: a credential or a route in it reaches every
# agent's sessions. So the contract is an allowlist, and this file holds every shipped pins file to it:
#
#   1. IT NAMES AN INSTALLED AGENT. <name>.pins.env.sh is sourced by the name of an enabled agent's manifest, so
#      a pins file with no agents.d/<name>.conf beside it is never sourced and reads as a packaging mistake.
#   2. IT SOURCES CLEAN and appends `--setenv=NAME=value` lines alone: no name-only import (`--setenv=NAME`, the shape
#      that forwards a value from the caller's environment), no PATH tail, and every value a path under /opt/ai-tools
#      or a switch (0/1) -- a state directory, a cache, an updater switch.
#   3. IT DOES NOT EXIT, EXEC, EXPORT, OR READ STDIN. Those are the fragment's two sanctioned exceptions and the
#      fragment reaches the launching agent's sessions alone; a pins file that took either would take it for every
#      agent's launch.
#
# The checker is driven on fixtures it must refuse -- a name-only import, a token value, a PATH tail -- so a green run
# is not an allowlist that allows everything. The last section holds the manifests' session_env and session_pins
# declarations to the files under session-env.d in both directions. Pure: the pins files and manifests are read
# from the checkout, the fixtures are files this test writes in its testdir, and no host state is read. Run without
# root.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB_DIR="${ROOT}/src/usr/local/lib/ai-tools"

section "session pins: every shipped <name>.pins.env.sh holds to the pins contract (unit)"

if [[ ! -d "${LIB_DIR}/session-env.d" ]]; then
    skip "session pins" "not a source checkout (no ${LIB_DIR}/session-env.d)"
    finish; exit
fi

mktestdir

# The allowlist. A pin is `--setenv=NAME=value`; NAME is an environment name and value is a path under the sandbox home
# or a one-character switch. Anything else -- a name-only import, a URL, a token, a PATH entry -- is refused.
readonly PIN_RE='^--setenv=[A-Z][A-Z0-9_]*=(/opt/ai-tools(/[A-Za-z0-9._-]+)*|[01])$'

# pins_effect <file>: print what sourcing <file> appends, one entry per line, PATH entries prefixed, in a clean shell
# under the shim's own options. A non-zero status is the file exiting or failing, which the caller reports.
pins_effect() {
    bash -c '
        set -euo pipefail
        declare -a session_environment_options=() session_path_entries=()
        source "$1"
        printf "%s\n" "${session_environment_options[@]+"${session_environment_options[@]}"}"
        printf "PATH:%s\n" "${session_path_entries[@]+"${session_path_entries[@]}"}"
    ' _ "$1" 2>&1
}

# check_pins <file> <label>: the three properties, each its own result line.
check_pins() {
    local file="$1" label="$2" name effect rc offending
    name="${file##*/}"; name="${name%.pins.env.sh}"
    if [[ -f "${LIB_DIR}/agents.d/${name}.conf" ]]; then
        pass "${label}: names the installed agent ${name}"
    else
        fail "${label}: no agent manifest ${LIB_DIR}/agents.d/${name}.conf -- the shim sources pins by an enabled agent's name, so this file is never sourced"
    fi
    effect="$(pins_effect "${file}")" && rc=0 || rc=$?
    if (( rc != 0 )); then
        fail "${label}: sourcing it fails (rc ${rc}): $(tr '\n' '|' <<<"${effect}" | cut -c1-200)"
        return 0
    fi
    offending="$(grep -vE "${PIN_RE}" <<<"${effect}" | grep -vx 'PATH:' || true)"
    if [[ -n "${offending}" ]]; then
        fail "${label}: appends something outside the pins allowlist: $(tr '\n' '|' <<<"${offending}")"
    elif ! grep -qE "${PIN_RE}" <<<"${effect}"; then
        fail "${label}: appends no pin at all"
    else
        pass "${label}: appends --setenv=NAME=value pins alone and no PATH entry: $(grep -E "${PIN_RE}" <<<"${effect}" | sed 's/^--setenv=//; s/=.*//' | tr '\n' ' ')"
    fi
    if ! grep -qE '^[^#]*\b(exit|exec|export|read)\b' "${file}"; then
        pass "${label}: does not exit, exec, export, or read stdin"
    else
        fail "${label}: carries an exit/exec/export/read outside a comment: $(grep -nE '^[^#]*\b(exit|exec|export|read)\b' "${file}" | awk 'NR <= 3' | tr '\n' '|')"
    fi
}

# ── 1. The shipped pins files ─────────────────────────────────────────────────────────────────
shipped=0
for pins_file in "${LIB_DIR}"/session-env.d/*.pins.env.sh; do
    [[ -e "${pins_file}" ]] || continue
    shipped=$(( shipped + 1 ))
    check_pins "${pins_file}" "${pins_file##*/}"
done
if (( shipped == 0 )); then
    fail "no pins file is shipped under ${LIB_DIR}/session-env.d -- every agent package ships one"
fi

# ── 2. The allowlist refuses what it exists to refuse ─────────────────────────────────────────
# Fixtures the allowlist must refuse, driven through the effect reader alone, so a pass over the shipped files is
# evidence about them and not about a pattern that matches anything.
section "session pins: the allowlist refuses a name-only import and a token value"
fixture="${TESTDIR}/fixture.pins.env.sh"
printf '%s\n' 'session_environment_options+=( "--setenv=ANTHROPIC_AUTH_TOKEN" )' > "${fixture}"
effect="$(pins_effect "${fixture}")"
if grep -qvE "${PIN_RE}|^PATH:\$" <<<"${effect}"; then
    pass "a name-only import (--setenv=NAME) is outside the allowlist"
else
    fail "a name-only import passed the allowlist: $(tr '\n' '|' <<<"${effect}")"
fi
printf '%s\n' 'session_environment_options+=( "--setenv=ANTHROPIC_BASE_URL=https://example.invalid" "--setenv=API_KEY=sk-test" )' > "${fixture}"
effect="$(pins_effect "${fixture}")"
if [[ "$(grep -vE "${PIN_RE}" <<<"${effect}" | grep -cv '^PATH:$')" -eq 2 ]]; then
    pass "a URL and a token value are outside the allowlist"
else
    fail "a URL or a token value passed the allowlist: $(tr '\n' '|' <<<"${effect}")"
fi
printf '%s\n' 'session_path_entries+=( "/opt/ai-tools/somewhere/bin" )' > "${fixture}"
effect="$(pins_effect "${fixture}")"
if grep -q '^PATH:/' <<<"${effect}" && grep -qvE "${PIN_RE}|^PATH:\$" <<<"${effect}"; then
    pass "a PATH tail is outside the allowlist"
else
    fail "a PATH tail passed the allowlist: $(tr '\n' '|' <<<"${effect}")"
fi

# ── 3. Each session-env file is declared, and each declaration has its file ───────────────────
# A provider's manifest declares the session-env files its package ships: session_env=yes for <name>.env.sh, read
# from an agent's or an integration's manifest, and session_pins=yes for an agent's <name>.pins.env.sh. ai-tools-run
# reads the declaration to tell a provider that does not ship a file from one whose file is gone, so a shipped file
# without its declaration is never missed, and a declaration without its file refuses every launch that reads it.
# The checker reads the manifests through the checkout's conf.lib.sh, the parser the shim reads them with, and is first
# driven over a fixture tree carrying each mismatch beside a matched pair.
section "session env: the manifests' declarations and the session-env files agree (unit)"

# manifest_value <manifest> <key> : print the key's value and return ai_tools_conf__read's status -- 0 present, 1 absent
# from a file read whole, 2 unread.
manifest_value() {
    bash -c 'source "$1" || exit 3; status=0; ai_tools_conf__read "$2" "$3" || status=$?
        printf "%s" "${ai_tools_conf__value}"; exit "${status}"' _ "${LIB_DIR}/conf.lib.sh" "$1" "$2"
}

# declaration_mismatches <lib-dir> : print one line per disagreement between the manifests under <lib-dir> and the files
# under its session-env.d, in both directions.
declaration_mismatches() {
    local lib_dir="$1" file name provider manifest key kind value status
    for file in "${lib_dir}"/session-env.d/*.env.sh; do
        [[ -e "${file}" ]] || continue
        name="${file##*/}"
        if [[ "${name}" == *.pins.env.sh ]]; then
            provider="${name%.pins.env.sh}" key=session_pins
            manifest="${lib_dir}/agents.d/${provider}.conf"
        else
            provider="${name%.env.sh}" key=session_env
            manifest="${lib_dir}/integrations.d/${provider}.conf"
            [[ -f "${manifest}" ]] || manifest="${lib_dir}/agents.d/${provider}.conf"
        fi
        if [[ ! -f "${manifest}" ]]; then
            printf '%s ships without a manifest for %s\n' "${name}" "${provider}"
            continue
        fi
        status=0; value="$(manifest_value "${manifest}" "${key}")" || status=$?
        [[ "${status}" -eq 0 && "${value}" == yes ]] \
            || printf '%s ships without %s=yes in %s (read %s, status %s)\n' "${name}" "${key}" "${manifest##*/}" \
                "${value:-<empty>}" "${status}"
    done
    for manifest in "${lib_dir}"/agents.d/*.conf "${lib_dir}"/integrations.d/*.conf; do
        [[ -e "${manifest}" ]] || continue
        provider="${manifest##*/}"; provider="${provider%.conf}"
        kind="${manifest%/*}"; kind="${kind##*/}"
        for key in session_env session_pins; do
            status=0; value="$(manifest_value "${manifest}" "${key}")" || status=$?
            case "${status}:${value}" in
                1:|0:no) continue ;;
                0:yes) ;;
                *) printf '%s/%s declares %s=%s (status %s), and the key takes yes or no\n' "${kind}" "${manifest##*/}" \
                       "${key}" "${value:-<empty>}" "${status}"; continue ;;
            esac
            if [[ "${key}" == session_pins && "${kind}" != agents.d ]]; then
                printf '%s/%s declares session_pins, which an agent manifest alone takes\n' "${kind}" "${manifest##*/}"
            elif [[ "${key}" == session_pins && ! -f "${lib_dir}/session-env.d/${provider}.pins.env.sh" ]]; then
                printf '%s/%s declares session_pins and %s.pins.env.sh is not shipped\n' "${kind}" "${manifest##*/}" \
                    "${provider}"
            elif [[ "${key}" == session_env && ! -f "${lib_dir}/session-env.d/${provider}.env.sh" ]]; then
                printf '%s/%s declares session_env and %s.env.sh is not shipped\n' "${kind}" "${manifest##*/}" \
                    "${provider}"
            fi
        done
    done
}

# The fixture: acme declares both and ships both (the matched pair), widget ships a fragment it does not declare, gizmo
# declares pins it does not ship, and sprocket declares a value outside yes and no.
fixture_lib="${TESTDIR}/lib"
mkdir -p "${fixture_lib}/agents.d" "${fixture_lib}/integrations.d" "${fixture_lib}/session-env.d"
printf 'session_env=yes\nsession_pins=yes\n' > "${fixture_lib}/agents.d/acme.conf"
: > "${fixture_lib}/session-env.d/acme.env.sh"; : > "${fixture_lib}/session-env.d/acme.pins.env.sh"
printf 'default_enable=no\n' > "${fixture_lib}/integrations.d/widget.conf"
: > "${fixture_lib}/session-env.d/widget.env.sh"
printf 'session_pins=yes\n' > "${fixture_lib}/agents.d/gizmo.conf"
printf 'session_env=maybe\n' > "${fixture_lib}/integrations.d/sprocket.conf"
fixture_mismatches="$(declaration_mismatches "${fixture_lib}")"
if [[ "$(grep -c . <<<"${fixture_mismatches}")" -eq 3 ]] \
        && grep -q '^widget.env.sh ships without session_env=yes' <<<"${fixture_mismatches}" \
        && grep -q '^agents.d/gizmo.conf declares session_pins and gizmo.pins.env.sh is not shipped' \
            <<<"${fixture_mismatches}" \
        && grep -q '^integrations.d/sprocket.conf declares session_env=maybe' <<<"${fixture_mismatches}"; then
    pass "control: the checker reports an undeclared fragment, a declared pins file not shipped, and a value outside yes and no, and passes the matched pair"
else
    fail "control: the checker did not report the fixture's three mismatches alone: $(tr '\n' '|' <<<"${fixture_mismatches}")"
fi

shipped_mismatches="$(declaration_mismatches "${LIB_DIR}")"
if [[ -z "${shipped_mismatches}" ]]; then
    pass "every shipped session-env file is declared in its provider's manifest, and every declaration has its file: $(
        cd "${LIB_DIR}/session-env.d" && printf '%s ' *.env.sh)"
else
    while IFS= read -r mismatch; do
        fail "${mismatch}"
    done <<<"${shipped_mismatches}"
fi

finish
