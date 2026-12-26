#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/integration/ai-tools-run.sh
# Integration: the session's confinement properties, the agent's session env, and ai-tools-run's re-validation of its
# whole wrapper contract -- every guarantee the shim itself makes, in the file beside it.
#
# Re-validation is defense in depth: a tampered env_keep value that survived sudo cannot redirect execution
# to an arbitrary binary or start the agent in the wrong directory (the wrapper is not a single point of trust). Those
# cases drive the deployed shim AS the agent with crafted env and assert it refuses at validation, BEFORE systemd-run.
#
# The executable is accepted only at an exact semver version directory inside the sandbox's own Node toolchain
# AND only when its launcher belongs to an ENABLED agent manifest -- an allowlist built from root-owned data,
# so an executable no manifest claims cannot start a session even when it sits in the toolchain. Both halves are
# asserted here.
#
# Every case carries an invalid input so the shim always exits early and never spawns a session; a timeout backstops
# that. Run as root.
#
# The SELinux fail-closed launch refusal (a mislabelled entrypoint under enforcing) is NOT exercised here: the gate keys
# on matchpathcon of the real /opt/ai-tools/.nvm path, so any end-to-end check must write a deliberately mislabelled
# file into the production toolchain tree, which this suite runs against on enforcing hosts -- an interrupted run could
# leave that leftover behind. The pure decision is covered hermetically in tests/unit/confinement.sh instead.
#
# run.sh: serial
#
# Serial under `run.sh -j`: it probes the fixed v0.0.1 version directory inside the live toolchain.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly CRUN="/opt/ai-tools/bin/ai-tools-run"
section "ai-tools-run: session confinement properties + agent session env"

if [[ ! -x "${CRUN}" ]]; then
    skip "ai-tools-run" "not installed at ${CRUN}"; finish; exit
fi

# Every enabled agent's session pins. An agent's pins are agent-specific, so they live in that agent's
# session-env.d/<name>.pins.env.sh, and the agent-agnostic shim sources EVERY enabled agent's pins into every session --
# after the integrations, so no integration overrides them, and before the launching agent's own fragment -- so an agent
# entrypoint started from inside another agent's session finds its state directory (launch.rule.md). The deployed files
# are read through the deployed resolver, so this does not name an agent: each enabled agent must ship a pins file
# that passes the trust predicate the shim applies, and each is SOURCED into the two arrays it is contracted to append
# to rather than grepped for strings, so a pins file that stops appending -- or appends to a renamed array -- fails here
# instead of silently costing every session that agent's environment. What a pin may be is the allowlist
# unit/session-env.sh holds every shipped pins file to; here the deployed set is held to its shape alone:
# `--setenv=NAME=value` lines, no name-only import and no PATH tail.
session_env_dir="/usr/local/lib/ai-tools/session-env.d"
# source_session_env <file>: print what sourcing <file> appends, one array entry per line, PATH entries prefixed.
source_session_env() {
    (
        declare -a session_environment_options=() session_path_entries=()
        # shellcheck source=/dev/null
        source "$1" 2>/dev/null || true
        printf '%s\n' "${session_environment_options[@]+"${session_environment_options[@]}"}"
        printf 'PATH:%s\n' "${session_path_entries[@]+"${session_path_entries[@]}"}"
    )
}
# shellcheck source=/dev/null
if ! source /usr/local/lib/ai-tools/conf.lib.sh 2>/dev/null \
        || ! source /usr/local/lib/ai-tools/providers.lib.sh 2>/dev/null \
        || ! declare -F ai_tools_providers__list_enabled_agents >/dev/null 2>&1; then
    skip "session pins" "the provider resolver is not deployed"
else
    enabled_agent_names="$(ai_tools_providers__list_enabled_agents 2>/dev/null | cut -f1)"
    [[ -n "${enabled_agent_names}" ]] || skip "session pins" "no agent is enabled on this host"
    while IFS= read -r enabled_agent; do
        [[ -n "${enabled_agent}" ]] || continue
        pins="${session_env_dir}/${enabled_agent}.pins.env.sh"
        if [[ ! -r "${pins}" ]]; then
            fail "enabled agent ${enabled_agent} ships no session pins at ${pins} -- a child of it started inside another agent's session runs without its state directory"
            continue
        fi
        if ai_tools_conf__is_trusted "${pins}"; then
            pass "${enabled_agent}'s session pins pass the trust predicate the shim applies"
        else
            fail "${enabled_agent}'s session pins would be skipped by the shim: ${pins} $(ai_tools_conf__read_untrusted_reason "${pins}")"
        fi
        pins_out="$(source_session_env "${pins}")"
        if [[ "$(grep -c '^--setenv=[A-Z][A-Z0-9_]*=.' <<<"${pins_out}")" -gt 0 ]] \
                && ! grep -qvE '^(--setenv=[A-Z][A-Z0-9_]*=.|PATH:$)' <<<"${pins_out}"; then
            pass "${enabled_agent}'s session pins append --setenv=NAME=value lines alone: $(grep '^--setenv' <<<"${pins_out}" | sed 's/^--setenv=//; s/=.*//' | tr '\n' ' ')"
        else
            fail "${enabled_agent}'s session pins append something other than --setenv=NAME=value lines: $(tr '\n' '|' <<<"${pins_out}")"
        fi
    done <<<"${enabled_agent_names}"
fi

# The claude-code pins by name -- each one is load-bearing and its loss is silent until a session dies or demands
# a fresh login -- and the claude-code fragment asserted to carry none of them: the fragment reaches claude-code
# sessions alone (the custom endpoint's token is in it), so a pin that slid back into it would be missing from every
# other agent's session while still passing a read of the pins file.
#   DISABLE_AUTOUPDATER  the node tree is read-only to the agent, so the in-session auto-updater
#                        would fail every launch (+ AVC); updates are the timer's job
#   CLAUDE_CONFIG_DIR    unpinned, the state file lands under the 2751 home root where the agent
#                        cannot create it, and every session demands a fresh login
#   NODE_COMPILE_CACHE   unpinned, the cache lands on the shared /tmp where a stale user_tmp_t
#                        entry denies node's own open() and the session dies at startup
claude_pins="${session_env_dir}/claude-code.pins.env.sh"
claude_fragment="${session_env_dir}/claude-code.env.sh"
if [[ ! -r "${claude_pins}" || ! -r "${claude_fragment}" ]]; then
    skip "claude-code session pins" "${claude_pins} or ${claude_fragment} unreadable"
else
    claude_pins_out="$(source_session_env "${claude_pins}")"
    claude_fragment_out="$(source_session_env "${claude_fragment}")"
    for pin in DISABLE_AUTOUPDATER=1 \
               CLAUDE_CONFIG_DIR=/opt/ai-tools/.claude \
               NODE_COMPILE_CACHE=/opt/ai-tools/.cache/node-compile-cache; do
        if grep -qxF -- "--setenv=${pin}" <<<"${claude_pins_out}"; then
            pass "claude-code's session pins carry ${pin}"
        else
            fail "claude-code's session pins do not carry ${pin} (${claude_pins})"
        fi
        if grep -q -- "--setenv=${pin%%=*}=" <<<"${claude_fragment_out}"; then
            fail "claude-code's fragment carries ${pin%%=*}, which reaches claude-code sessions alone -- it belongs in ${claude_pins}"
        else
            pass "claude-code's fragment leaves ${pin%%=*} to the pins"
        fi
    done
fi

# The shim's order, read as source: the integrations' fragments, then every enabled agent's pins, then the launching
# agent's fragment. No refusal the shim can be driven to reveals the order (the one gate past the fragments needs
# a valid launch), so the three calls are held to their line order, the way the entrypoint re-check is.
crun_integrations_line="$(grep -m1 -n 'ai_tools_providers__list_enabled_integrations' "${CRUN}" | cut -d: -f1 || true)"
# shellcheck disable=SC2016  # grep patterns over the shim's own text
crun_pins_line="$(grep -m1 -n 'source_session_env_fragment "\${enabled_agent_name}" pins' "${CRUN}" | cut -d: -f1 || true)"
crun_agent_line="$(grep -m1 -n '^    source_session_env_fragment "\${agent_name}"$' "${CRUN}" | cut -d: -f1 || true)"
if [[ -z "${crun_integrations_line}" || -z "${crun_pins_line}" || -z "${crun_agent_line}" ]]; then
    fail "ai-tools-run does not source the integrations, every enabled agent's pins, and the launching agent's fragment (integrations '${crun_integrations_line}', pins '${crun_pins_line}', agent '${crun_agent_line}')"
elif (( crun_integrations_line < crun_pins_line && crun_pins_line < crun_agent_line )); then
    pass "ai-tools-run sources the integrations, then every enabled agent's pins, then the launching agent's fragment"
else
    fail "ai-tools-run sources the session env out of order (integrations line ${crun_integrations_line}, pins line ${crun_pins_line}, agent line ${crun_agent_line})"
fi

# Every journal query the shim prints carries the writer's _UID, so a query by tag reads the shim's own lines
# and not a line another account wrote under the same tag (logging.rule.md). Read as source: the shim prints each query
# on a refusal or a warning a test does not reach without a launch.
crun_queries="$(grep -n 'journalctl' "${CRUN}" || true)"
crun_queries_without_uid="$(grep -v '_UID=' <<< "${crun_queries}" || true)"
if [[ -z "${crun_queries}" ]]; then
    fail "ai-tools-run prints no journal query -- this reads none"
elif [[ -z "${crun_queries_without_uid}" ]]; then
    pass "every journal query ai-tools-run prints carries _UID ($(grep -c . <<< "${crun_queries}") queries)"
else
    fail "a journal query in ai-tools-run lacks _UID: ${crun_queries_without_uid}"
fi

# An untrusted session-env directory, pins file or fragment refuses the launch under MSG-A5Z2, naming the owner and mode
# the predicate read: a fragment carries what the operator configured for its provider, so a launch without it would run
# a session the operator did not set up. Driving the shim would need a valid launch, so the sourcing functions
# and `refuse` are read out of the installed shim and run over a root-owned fixture directory, with the installed
# provider library reading root-owned fixture manifests and the integration list stubbed. The control is the trusted
# tree, which sources the integration, the pins and the fragment in order; each untrusted fixture's mode is read back
# before its run. The boundary half is boundary/providers.sh's session-env.d rows.
[[ -n "${TESTDIR:-}" ]] || mktestdir
if ! read_functions crun_session_env_functions "${CRUN}" refuse source_session_env_fragment \
        _ai_tools_run__prepare_session_env_file _ai_tools_run__resolve_session_env_manifest_path \
        _ai_tools_run__format_package_remedy _ai_tools_run__refuse_unknown_session_env_declaration \
        _ai_tools_run__refuse_missing_session_env_file _ai_tools_run__refuse_untrusted_session_env \
        _ai_tools_run__refuse_unreadable_session_env _ai_tools_run__refuse_missing_session_env_dir \
        _ai_tools_run__source_session_env; then
    note "the session-env functions" "an installed shim older than this checkout reads this way until a reinstall"
else
    crun_env_dir="${TESTDIR}/session-env.d"
    install -d -o root -g root -m 0755 "${crun_env_dir}"
    # crun_env_file <name> <setenv> : a root-owned 0644 file appending one --setenv= entry.
    crun_env_file() {
        printf 'session_environment_options+=( "--setenv=%s" )\n' "$2" > "${crun_env_dir}/$1"
        chown root:root "${crun_env_dir}/$1"; chmod 0644 "${crun_env_dir}/$1"
    }
    crun_env_file widget.env.sh WIDGET=1; crun_env_file acme.pins.env.sh ACME_PIN=1; crun_env_file acme.env.sh ACME=1
    # The fixture manifests: the integration widget declares its fragment, the agent acme its fragment and its pins.
    # crun_manifest <kind-dir> <name> <line>... : a root-owned 0644 manifest holding the lines.
    crun_agents_dir="${TESTDIR}/session-env-agents.d" crun_integrations_dir="${TESTDIR}/session-env-integrations.d"
    install -d -o root -g root -m 0755 "${crun_agents_dir}" "${crun_integrations_dir}"
    crun_manifest() {
        local manifest="$1/$2.conf"; shift 2
        printf '%s\n' "$@" > "${manifest}"; chown root:root "${manifest}"; chmod 0644 "${manifest}"
    }
    crun_manifest "${crun_integrations_dir}" widget default_enable=no session_env=yes
    crun_manifest "${crun_agents_dir}" acme npm_package=acme launcher=acme session_env=yes session_pins=yes
    # The inner script crun_session_env_run and crun_session_env_as_sandbox take: the installed libraries
    # over the fixture manifests, the integration list stubbed after the provider library loads, and the enabled agents
    # from the fifth argument, acme launching.
    # shellcheck disable=SC2016  # the inner shell expands these
    crun_session_env_script='set -euo pipefail
        AI_TOOLS_AGENTS_DIR="$3" AI_TOOLS_INTEGRATIONS_DIR="$4"
        source /usr/local/lib/ai-tools/msg.lib.sh; source /usr/local/lib/ai-tools/conf.lib.sh
        source /usr/local/lib/ai-tools/providers.lib.sh
        audit() { :; }
        ai_tools_providers__list_enabled_integrations() { printf "widget\n"; }
        SESSION_ENV_DIR="$1" agent_name=acme
        declare -a enabled_agent_names=() session_environment_options=() session_path_entries=()
        read -ra enabled_agent_names <<< "$5"
        eval "$2"
        _ai_tools_run__source_session_env
        printf "OPTIONS=%s\n" "${session_environment_options[*]}"
        printf "EXPORTED=%s\n" "$(printenv fragment_path || printf unset)"'
    # crun_session_env_run [enabled-agents] : the sourcing over the fixture, leaving $crun_env_status and $crun_env_out.
    crun_session_env_run() {
        crun_env_status=0
        crun_env_out="$(env -i PATH=/usr/bin:/bin /usr/bin/bash -c "${crun_session_env_script}" _ "${crun_env_dir}" \
            "${crun_session_env_functions}" "${crun_agents_dir}" "${crun_integrations_dir}" "${1:-acme}" 2>&1)" \
            || crun_env_status=$?
    }
    crun_session_env_run
    if [[ "${crun_env_status}" -eq 0 \
            && "${crun_env_out}" == *"OPTIONS=--setenv=WIDGET=1 --setenv=ACME_PIN=1 --setenv=ACME=1"* ]]; then
        pass "control: a trusted session-env tree sources the integration, the pins and the fragment in order"
        # crun_env_refused <what> <path> <mode-read-back> : the last run refused under MSG-A5Z2, naming <path>
        # with the mode it read.
        crun_env_refused() {
            if [[ "$(stat -c '%u %a' "$2")" != "0 $3" ]]; then
                fail "fixture: $2 is not root-owned $3 ($(stat -c '%u %a' "$2"))"
            elif [[ "${crun_env_status}" -eq 0 ]]; then
                fail "$1: the launch went on: ${crun_env_out}"
            else
                assert_msg MSG-A5Z2 "${crun_env_out}" "$1"
                [[ "${crun_env_out}" == *"$2: owner=0 mode=$3,"* ]] \
                    && pass "and the refusal names $(basename -- "$2") with the owner and mode it read" \
                    || fail "the refusal does not name $2 with what it read: ${crun_env_out}"
            fi
        }
        chmod 0775 "${crun_env_dir}"; crun_session_env_run
        crun_env_refused "a group-writable session-env directory refuses the launch" "${crun_env_dir}" 775
        chmod 0755 "${crun_env_dir}"
        for crun_env_name in widget.env.sh acme.pins.env.sh acme.env.sh; do
            chmod 0664 "${crun_env_dir}/${crun_env_name}"; crun_session_env_run
            crun_env_refused "a group-writable ${crun_env_name} refuses the launch" "${crun_env_dir}/${crun_env_name}" 664
            chmod 0644 "${crun_env_dir}/${crun_env_name}"
        done
        mv "${crun_env_dir}/acme.env.sh" "${TESTDIR}/acme.env.sh"
        ln -s "${TESTDIR}/acme.env.sh" "${crun_env_dir}/acme.env.sh"; crun_session_env_run
        if [[ "${crun_env_status}" -ne 0 ]]; then
            assert_msg MSG-A5Z2 "${crun_env_out}" "a symlinked fragment refuses the launch"
        else
            fail "a symlinked fragment was sourced: ${crun_env_out}"
        fi
        rm -f "${crun_env_dir}/acme.env.sh"; ln -s "${TESTDIR}/absent.env.sh" "${crun_env_dir}/acme.env.sh"
        crun_session_env_run
        if [[ "${crun_env_status}" -ne 0 ]]; then
            assert_msg MSG-A5Z2 "${crun_env_out}" "a dangling fragment symlink refuses the launch, not read as an absent file"
        else
            fail "a dangling fragment symlink read as an absent fragment: ${crun_env_out}"
        fi
        rm -f "${crun_env_dir}/acme.env.sh"; crun_env_file acme.env.sh ACME=1
        # A session-env directory that does not exist, and a name there that is not a directory, each refuse
        # under MSG-M8Z9: ai-tools-base ships the directory, so every provider's file would otherwise read as absent.
        mv "${crun_env_dir}" "${TESTDIR}/session-env.d.aside"
        if [[ -e "${crun_env_dir}" || -L "${crun_env_dir}" ]]; then
            fail "fixture: ${crun_env_dir} still exists after it was moved aside"
        else
            crun_session_env_run
            if [[ "${crun_env_status}" -ne 0 ]]; then
                assert_msg MSG-M8Z9 "${crun_env_out}" "a session-env directory that does not exist refuses the launch"
            else
                fail "a session-env directory that does not exist launched without any provider's file: ${crun_env_out}"
            fi
        fi
        printf '%s\n' '# not a directory' > "${crun_env_dir}"; chown root:root "${crun_env_dir}"; chmod 0644 "${crun_env_dir}"
        if [[ "$(stat -c '%F %u %a' "${crun_env_dir}")" != "regular file 0 644" ]]; then
            fail "fixture: ${crun_env_dir} is not a root-owned 644 regular file ($(stat -c '%F %u %a' "${crun_env_dir}"))"
        else
            crun_session_env_run
            if [[ "${crun_env_status}" -ne 0 ]]; then
                assert_msg MSG-M8Z9 "${crun_env_out}" "a root-owned file in the session-env directory's place refuses the launch"
            else
                fail "a root-owned file in the session-env directory's place launched without any provider's file: ${crun_env_out}"
            fi
        fi
        rm -f "${crun_env_dir}"; mv "${TESTDIR}/session-env.d.aside" "${crun_env_dir}"
        # A file its provider's manifest declares and the directory does not hold refuses under MSG-H3E6, naming
        # the provider; a declaration that is empty, outside yes and no, or in a manifest the reader refuses as trusted
        # data refuses under MSG-C8T4. A file present without a declaration is sourced, and a provider declaring
        # neither file and shipping none starts. Each case reads its manifest line or the file's absence back before its
        # run. crun_env_refused_under <what> <code> <name> : the last run refused under <code>, naming
        # <name>.
        crun_env_refused_under() {
            if [[ "${crun_env_status}" -eq 0 ]]; then
                fail "$1: the launch went on: ${crun_env_out}"
            else
                assert_msg "$2" "${crun_env_out}" "$1"
                [[ "${crun_env_out}" == *"$3"* ]] && pass "and the refusal names $3" \
                    || fail "the refusal does not name $3: ${crun_env_out}"
            fi
        }
        mv "${crun_env_dir}/acme.env.sh" "${TESTDIR}/acme.env.sh.aside"
        if [[ -e "${crun_env_dir}/acme.env.sh" ]] || ! grep -qx 'session_env=yes' "${crun_agents_dir}/acme.conf"; then
            fail "fixture: acme.env.sh is still present, or acme.conf does not declare session_env=yes"
        else
            crun_session_env_run
            crun_env_refused_under "a fragment the launching agent's manifest declares and the directory does not hold refuses the launch" MSG-H3E6 \
                "${crun_env_dir}/acme.env.sh"
        fi
        mv "${TESTDIR}/acme.env.sh.aside" "${crun_env_dir}/acme.env.sh"
        # Every enabled agent's pins are sourced on every launch, so another enabled agent's declared pins file that is
        # missing refuses acme's launch, naming that agent.
        crun_manifest "${crun_agents_dir}" gizmo npm_package=gizmo launcher=gizmo session_pins=yes
        if [[ -e "${crun_env_dir}/gizmo.pins.env.sh" ]] || ! grep -qx 'session_pins=yes' "${crun_agents_dir}/gizmo.conf"; then
            fail "fixture: gizmo.pins.env.sh is present, or gizmo.conf does not declare session_pins=yes"
        else
            crun_session_env_run "acme gizmo"
            crun_env_refused_under "another enabled agent's declared pins file that is missing refuses the launch" MSG-H3E6 \
                "the gizmo manifest"
        fi
        rm -f "${crun_agents_dir}/gizmo.conf"
        for crun_declaration in 'session_env=' 'session_env=maybe'; do
            crun_manifest "${crun_integrations_dir}" widget default_enable=no "${crun_declaration}"
            if ! grep -qx "${crun_declaration}" "${crun_integrations_dir}/widget.conf"; then
                fail "fixture: widget.conf does not hold ${crun_declaration}"
                continue
            fi
            crun_session_env_run
            crun_env_refused_under "a manifest declaring ${crun_declaration:-session_env=} refuses the launch" MSG-C8T4 \
                "${crun_integrations_dir}/widget.conf"
        done
        crun_manifest "${crun_integrations_dir}" widget default_enable=no session_env=yes
        chmod 0664 "${crun_integrations_dir}/widget.conf"
        if [[ "$(stat -c '%u %a' "${crun_integrations_dir}/widget.conf")" != "0 664" ]]; then
            fail "fixture: widget.conf is not root-owned 664 ($(stat -c '%u %a' "${crun_integrations_dir}/widget.conf"))"
        else
            crun_session_env_run
            crun_env_refused_under "a manifest the reader does not read as trusted data refuses the launch" MSG-C8T4 \
                "${crun_integrations_dir}/widget.conf: the manifest cannot be read as trusted data"
        fi
        crun_manifest "${crun_integrations_dir}" widget default_enable=no
        if grep -q '^session_env' "${crun_integrations_dir}/widget.conf" || [[ ! -e "${crun_env_dir}/widget.env.sh" ]]; then
            fail "fixture: widget.conf declares session_env, or widget.env.sh is absent"
        else
            crun_session_env_run
            if [[ "${crun_env_status}" -eq 0 \
                    && "${crun_env_out}" == *"OPTIONS=--setenv=WIDGET=1 --setenv=ACME_PIN=1 --setenv=ACME=1"* ]]; then
                pass "a fragment present without its provider's declaration is sourced"
            else
                fail "a fragment present without its provider's declaration was not sourced (status ${crun_env_status}): ${crun_env_out}"
            fi
        fi
        mv "${crun_env_dir}/widget.env.sh" "${TESTDIR}/widget.env.sh.aside"
        if [[ -e "${crun_env_dir}/widget.env.sh" ]]; then
            fail "fixture: widget.env.sh is still present"
        else
            crun_session_env_run
            if [[ "${crun_env_status}" -eq 0 && "${crun_env_out}" == *"OPTIONS=--setenv=ACME_PIN=1 --setenv=ACME=1"* ]]; then
                pass "control: a provider that declares no fragment and ships none starts without one"
            else
                fail "a provider that declares no fragment and ships none refused the launch (status ${crun_env_status}): ${crun_env_out}"
            fi
        fi
        mv "${TESTDIR}/widget.env.sh.aside" "${crun_env_dir}/widget.env.sh"
        crun_manifest "${crun_integrations_dir}" widget default_enable=no session_env=yes
        # The launching agent's fragment may export a variable for a name-only `--setenv`, so the function that sources
        # it does not hold a local a name could collide with: the fragment's export of fragment_path reaches the caller.
        printf '%s\n' 'export fragment_path=kept' 'session_environment_options+=( "--setenv=ACME=1" )' \
            > "${crun_env_dir}/acme.env.sh"
        crun_session_env_run
        if [[ "${crun_env_status}" -eq 0 && "${crun_env_out}" == *"EXPORTED=kept"* ]]; then
            pass "a variable the launching agent's fragment exports reaches the caller, whatever its name"
        else
            fail "a variable the launching agent's fragment exports did not reach the caller (status ${crun_env_status}): ${crun_env_out}"
        fi
        crun_env_file acme.env.sh ACME=1
        # The refusals name the package rpm reads as the manifest's owner and offer the source install in every case,
        # since a source install over the packages leaves rpm naming the package of a file it replaced; a lookup
        # that does not answer one name reads as unknown. The shim runs the lookup as the sandbox account, so the owned
        # case runs there, against root's own reading of a shipped manifest's owner as the control; a PATH without rpm
        # is the failed lookup. Each case requires the runner's status 0 beside its text. crun_remedy_run <runner>
        # <PATH> <manifest> : the remedy as the runner prints it, leaving $crun_remedy and $crun_remedy_status.
        crun_remedy_run() {
            crun_remedy_status=0
            # shellcheck disable=SC2016  # the inner shell expands these
            crun_remedy="$("$1" /usr/bin/bash -c 'set -euo pipefail; PATH="$2"; eval "$1"
                _ai_tools_run__format_package_remedy "$3"' _ "${crun_session_env_functions}" "$2" "$3" 2>&1)" \
                || crun_remedy_status=$?
        }
        crun_as_root() { env -i "$@"; }
        crun_remedy_run crun_as_root /usr/sbin:/usr/bin "${crun_agents_dir}/acme.conf"
        if [[ "${crun_remedy_status}" -eq 0 \
                && "${crun_remedy}" == *"rpm did not name the manifest's package"*"rpm -qf ${crun_agents_dir}/acme.conf"*"sudo ./install.sh install"* \
                && "${crun_remedy}" != *"dnf reinstall"* ]]; then
            pass "a manifest rpm names no package for reads as unknown, with the source install offered"
        else
            fail "the remedy for a manifest rpm names no package for (status ${crun_remedy_status}): ${crun_remedy}"
        fi
        crun_owned_manifest="" crun_owner=""
        for crun_candidate in /usr/local/lib/ai-tools/agents.d/*.conf /usr/local/lib/ai-tools/integrations.d/*.conf; do
            [[ -f "${crun_candidate}" ]] || continue
            crun_owner="$(rpm -qf --queryformat '%{NAME}\n' -- "${crun_candidate}" 2>/dev/null)" || crun_owner=""
            if [[ "${crun_owner}" =~ ^[A-Za-z0-9._+-]+$ ]]; then crun_owned_manifest="${crun_candidate}"; break; fi
        done
        if [[ -z "${crun_owned_manifest}" ]]; then
            skip "the package a refusal names" "root's rpm names no package for a shipped manifest on this host"
        else
            crun_remedy_run as_sandbox /usr/sbin:/usr/bin "${crun_owned_manifest}"
            if [[ "${crun_remedy_status}" -eq 0 \
                    && "${crun_remedy}" == *"rpm names ${crun_owner} as the manifest's package"*"sudo dnf reinstall ${crun_owner}"*"sudo ./install.sh install"* ]]; then
                pass "as the sandbox account, a manifest root's rpm reads as ${crun_owner}'s names it, beside the source install"
            else
                fail "as the sandbox account, the remedy for ${crun_owned_manifest} does not name ${crun_owner}, root's reading, beside the source install (status ${crun_remedy_status}): ${crun_remedy}"
            fi
            crun_empty_path="${TESTDIR}/empty-path"; install -d -o root -g root -m 0755 "${crun_empty_path}"
            crun_remedy_run as_sandbox "${crun_empty_path}" "${crun_owned_manifest}"
            if [[ "${crun_remedy_status}" -eq 0 \
                    && "${crun_remedy}" == *"rpm did not name the manifest's package"*"rpm -qf ${crun_owned_manifest}"*"sudo ./install.sh install"* \
                    && "${crun_remedy}" != *"dnf reinstall"* ]]; then
                pass "a lookup with no rpm to run reads as unknown, not as a manifest no package owns"
            else
                fail "a lookup with no rpm to run did not read as unknown (status ${crun_remedy_status}): ${crun_remedy}"
            fi
        fi
        # The trust predicate reads owner and mode alone, so a root-owned directory the sandbox account cannot search,
        # or a fragment it cannot read, passes it; each refuses under MSG-B9Y2, where a fragment in an unsearchable
        # directory would read as absent. Root reads past every mode, so these run as the sandbox account (as_sandbox),
        # with the same tree searchable and readable as the control. crun_session_env_as_sandbox : the sourcing
        # as the sandbox account, leaving $crun_env_status and $crun_env_out.
        crun_session_env_as_sandbox() {
            crun_env_status=0
            crun_env_out="$(as_sandbox /usr/bin/bash -c "${crun_session_env_script}" _ "${crun_env_dir}" \
                "${crun_session_env_functions}" "${crun_agents_dir}" "${crun_integrations_dir}" acme 2>&1)" \
                || crun_env_status=$?
        }
        crun_session_env_as_sandbox
        if [[ "${crun_env_status}" -ne 0 \
                || "${crun_env_out}" != *"OPTIONS=--setenv=WIDGET=1 --setenv=ACME_PIN=1 --setenv=ACME=1"* ]]; then
            fail "control: the sandbox account did not source the readable tree in order (status ${crun_env_status}): ${crun_env_out}"
        else
            pass "control: the sandbox account sources a searchable, readable session-env tree in order"
            chmod 0700 "${crun_env_dir}"
            if [[ "$(stat -c '%u %a' "${crun_env_dir}")" != "0 700" ]]; then
                fail "fixture: ${crun_env_dir} is not root-owned 700 ($(stat -c '%u %a' "${crun_env_dir}"))"
            else
                crun_session_env_as_sandbox
                if [[ "${crun_env_status}" -ne 0 ]]; then
                    assert_msg MSG-B9Y2 "${crun_env_out}" "a session-env directory the sandbox account cannot search refuses the launch"
                else
                    fail "a session-env directory the sandbox account cannot search launched without its fragments: ${crun_env_out}"
                fi
            fi
            chmod 0755 "${crun_env_dir}"; chmod 0600 "${crun_env_dir}/acme.env.sh"
            if [[ "$(stat -c '%u %a' "${crun_env_dir}/acme.env.sh")" != "0 600" ]]; then
                fail "fixture: acme.env.sh is not root-owned 600 ($(stat -c '%u %a' "${crun_env_dir}/acme.env.sh"))"
            else
                crun_session_env_as_sandbox
                if [[ "${crun_env_status}" -ne 0 ]]; then
                    assert_msg MSG-B9Y2 "${crun_env_out}" "a fragment the sandbox account cannot read refuses the launch"
                else
                    fail "a fragment the sandbox account cannot read was passed over: ${crun_env_out}"
                fi
            fi
            chmod 0644 "${crun_env_dir}/acme.env.sh"
        fi
    else
        fail "control: the trusted session-env tree did not source in order (status ${crun_env_status}): ${crun_env_out}"
    fi
fi

# A down handback socket prints a NOTICE naming a handback of the project, except for a run that writes to no project:
# a print-and-exit run takes the sandbox home as its working directory, which the session-end sweep leaves alone too.
# The preflight is read out of the installed shim with its socket constant pointed at a path no socket holds, and run
# with each working directory; a project directory is the control, which prints the notice.
# shellcheck disable=SC2016  # the shim's own text
crun_socket_block="$(awk '/^readonly HANDBACK_SOCKET=/ { inside = 1 } inside { print } inside && /^fi$/ { exit }' "${CRUN}" \
    | sed 's#^readonly HANDBACK_SOCKET=.*#readonly HANDBACK_SOCKET="/nonexistent/ai-tools-test/handback.sock"#')"
if [[ "$(grep -c '^readonly HANDBACK_SOCKET="/nonexistent/' <<< "${crun_socket_block}")" != 1 ]]; then
    fail "ai-tools-run's socket preflight is not where this reads it -- an installed shim older than this checkout reads this way until a reinstall"
else
    # crun_socket_notice <working-directory> : what the preflight prints with the socket down.
    crun_socket_notice() {
        # shellcheck disable=SC2016  # the inner shell expands these
        env -i PATH=/usr/bin:/bin AI_TOOLS_MSG_PLAIN=1 /usr/bin/bash -c 'set -euo pipefail
            source /usr/local/lib/ai-tools/msg.lib.sh
            audit() { :; }
            SANDBOX_HOME=/opt/ai-tools session_working_directory="$1"
            eval "$2"' _ "$1" "${crun_socket_block}" 2>&1 || true
    }
    crun_project_notice="$(crun_socket_notice "${TESTDIR}")"
    if [[ "${crun_project_notice}" != *"atr projects handback ${TESTDIR}"* ]]; then
        fail "control: a project directory with the socket down printed '${crun_project_notice}'"
    else
        pass "control: a project directory with the socket down prints the notice naming its handback"
        crun_home_notice="$(crun_socket_notice /opt/ai-tools)"
        [[ -z "${crun_home_notice}" ]] \
            && pass "a print-and-exit run in the sandbox home prints no handback notice" \
            || fail "a run in the sandbox home printed '${crun_home_notice}'"
    fi
fi

# ai-tools-run pins the session's kernel-confinement properties on the transient unit:
# RestrictNamespaces=yes (the seccomp filter that blocks clone(CLONE_NEWUSER) and forces
# PR_SET_NO_NEW_PRIVS) and NoNewPrivileges=yes. These are trust-chain step 4; a revert here would launch sessions
# without namespace isolation or with SUID escalation reachable, and the only other signal is an on-box AVC. Pin them
# statically alongside DISABLE_AUTOUPDATER (the sibling self-update pin) so a regression fails the suite, not just
# enforcing bring-up. The properties reach systemd-run as `--property=NAME=yes`.
for prop in RestrictNamespaces NoNewPrivileges; do
    if grep -qE -- "--property=${prop}=yes" "${CRUN}"; then
        pass "ai-tools-run pins ${prop}=yes on the session unit"
    else
        fail "ai-tools-run does not pin ${prop}=yes -- session confinement (trust-chain step 4) weakened"
    fi
done
# The two guards ahead of every trust read, driven inside an unprivileged user namespace the sandbox account creates --
# the state RestrictNamespaces=yes keeps a session from reaching, so the shim runs outside a session
# through the sandbox-exec helper (why that map matters: providers.rule.md, ref-section-x4z9). The map does not carry
# host root, so the library directory reads as owned by the overflow uid and the opening gate refuses; were it mapped,
# the creator reads as uid 0 and the principal guard refuses. Skipped where the account is refused the namespace.
if ! as_sandbox /usr/bin/unshare -Ur true >/dev/null 2>&1; then
    skip "ai-tools-run refuses a launch from inside a user namespace" "unshare -Ur is not permitted for ${SANDBOX_USER}"
else
    ns_out="$(as_sandbox /usr/bin/unshare -Ur "${CRUN}" 2>&1 || true)"
    if [[ "${ns_out}" == *"is not root's alone"* || "${ns_out}" == *"must run as"* ]]; then
        pass "ai-tools-run refuses a launch from inside a user namespace, before any trust read"
    else
        fail "ai-tools-run did not refuse inside a user namespace: ${ns_out//$'\n'/; }"
    fi
fi
# The library-directory gate refuses on every non-zero stat status, whatever stat printed: output reading `0 755`
# from a stat that failed is not a reading. The gate is read out of the installed shim and run with stat a shell
# function; the same output at exit 0 is the control, which passes.
crun_lib_gate="$(awk '/^lib_dir_metadata="" lib_dir_reason=""$/ { inside = 1 } inside { print } inside && /^fi$/ && ++closed == 2 { exit }' "${CRUN}")"
if [[ "$(grep -c '^fi$' <<< "${crun_lib_gate}")" != 2 ]]; then
    fail "ai-tools-run's library-directory gate is not where this reads it -- an installed shim older than this checkout reads this way until a reinstall"
else
    # crun_lib_gate_run <stat-status> : the gate over a stat printing `0 755` and exiting <stat-status>.
    crun_lib_gate_run() {
        # shellcheck disable=SC2016  # the inner shell expands these
        env -i PATH=/usr/bin:/bin /usr/bin/bash -c 'set -euo pipefail
            fixture_stat_status="$1"
            stat() { printf "0 755\n"; return "${fixture_stat_status}"; }
            AI_TOOLS_RUN__LIB_DIR=/usr/local/lib/ai-tools
            eval "$2"
            printf "passed\n"' _ "$1" "${crun_lib_gate}" 2>&1 || true
    }
    crun_lib_passing="$(crun_lib_gate_run 0)"
    if [[ "${crun_lib_passing}" != passed ]]; then
        fail "control: a stat printing 0 755 at exit 0 did not pass the gate: ${crun_lib_passing}"
    else
        pass "control: a stat printing 0 755 at exit 0 passes the library-directory gate"
        crun_lib_failing="$(crun_lib_gate_run 1)"
        if [[ "${crun_lib_failing}" != *passed* ]]; then
            assert_msg MSG-T9H5 "${crun_lib_failing}" "a stat that exits non-zero refuses, whatever it printed"
        else
            fail "a stat that exited 1 after printing 0 755 passed the gate"
        fi
    fi
fi
# UMask=0007 keeps agent-written files 660/770 (world stripped, operator+agent co-writers).
if grep -qE -- '--property=UMask=0007' "${CRUN}"; then
    pass "ai-tools-run pins UMask=0007 on the session unit"
else
    fail "ai-tools-run does not pin UMask=0007 -- agent files may be born world-accessible"
fi
# The resource profile caps a session that runs away (launch.rule.md): reclaim pressure, a hard memory limit, no swap,
# and a task budget. Pinned by value, since a profile changed here changes what every session on the host may hold. Each
# shim line ends in a continuation after the value, so the match closes on whitespace or on the line end.
for prop in MemoryHigh=6G MemoryMax=8G MemorySwapMax=0 TasksMax=1024; do
    if grep -qE -- "--property=${prop}([[:space:]]|\$)" "${CRUN}"; then
        pass "ai-tools-run pins ${prop} on the session unit"
    else
        fail "ai-tools-run does not pin ${prop} -- a session is unbounded there"
    fi
done
# The shim turns systemd-run's background tint off on the invocation itself (launch.rule.md); asserted on the line
# before the command, where sudo's reset environment cannot supply it.
if grep -qE -- '^SYSTEMD_TINT_BACKGROUND=0 \\$' "${CRUN}"; then
    pass "ai-tools-run turns systemd-run's terminal tint off"
else
    fail "ai-tools-run does not set SYSTEMD_TINT_BACKGROUND=0 on systemd-run -- the tint and its terminal query are back"
fi

# Ownership handback needs exactly one driver. The shim sweeps the project at session end for every agent EXCEPT one
# whose manifest declares handback=hooks, and the deployed claude-code manifest must be that one: its own
# PostToolUse/Stop hooks already converge the tree per turn, so a lost declaration would add a full-tree walk to the end
# of every Claude session. Read through the resolver, the same accessor the shim uses.
agent_manifest="/usr/local/lib/ai-tools/agents.d/claude-code.conf"
providers_lib="/usr/local/lib/ai-tools/providers.lib.sh"
# shellcheck source=/dev/null
if [[ ! -r "${agent_manifest}" ]] || ! source "${providers_lib}" 2>/dev/null \
        || ! declare -F ai_tools_providers__is_exit_sweep_required >/dev/null 2>&1; then
    skip "claude-code handback declaration" "manifest or provider resolver not deployed"
elif ai_tools_providers__is_exit_sweep_required "$(ai_tools_providers__read_agent_manifest_field claude-code handback || true)"; then
    fail "claude-code does not declare handback=hooks (${agent_manifest}) -- every session would end with a redundant full-tree sweep"
else
    pass "claude-code declares handback=hooks, so the shim adds no session-end sweep"
fi

section "ai-tools-run: AI_TOOLS_AGENT_EXEC / AI_TOOLS_PROJECT_DIR re-validation"

if ! command -v runuser >/dev/null 2>&1; then
    skip "ai-tools-run revalidation" "runuser unavailable"; finish; exit
fi

# check_replacement <label> <output> <expected> : pass when <output> ends with the lines of <expected> and carries
# the removal, `atr stop` and the provisioning command only where <expected> does, and no `sudo rm` as root.
check_replacement() {
    local label="$1" output="$2" expected="$3" expected_count pattern
    expected_count="$(grep -c '' <<<"${expected}" || true)"
    for pattern in ' rm -rf ' '^  atr stop$' '^  atr admin system bootstrap$'; do
        if [[ "$(grep -c -- "${pattern}" <<<"${output}" || true)" != "$(grep -c -- "${pattern}" <<<"${expected}" || true)" ]]; then
            fail "${label}: '${pattern}' is not printed as often as the replacement holds it: $(tr '\n' '|' <<<"${output}")"
            return 0
        fi
    done
    if [[ "$(tail -n "${expected_count}" <<<"${output}")" == "${expected}" ]] && ! grep -qF 'sudo rm' <<<"${output}"; then
        pass "${label}"
    else
        fail "${label}: the replacement printed: $(tr '\n' '|' <<<"${output}")"
    fi
}

# Every case up to the source-order section drives the shim as the agent, and the shim refuses ahead of the executable
# check while no agent is enabled (the harness's provisioned_agent read): one skip names that state and the command
# that ends it.
if ! provisioned_agent; then
    skip_unprovisioned "ai-tools-run launch refusals (re-validation, residue, the migrated control)"
else

# The shim is agent-agnostic, so these cases take the first provisioned agent's launcher rather than naming one; the pin
# cases at (8) run for every agent whose entrypoint is ready.
IFS=$'\t' read -r _ launcher < <(provisioned_launchers) || true

# Run ai-tools-run AS the agent with a clean, explicitly-set AI_TOOLS_AGENT_EXEC/AI_TOOLS_PROJECT_DIR (`env -u` clears
# any inherited value first, so the case is deterministic). timeout backstops the design guarantee that every case exits
# at validation, never reaching the launch.
run_crun() {  # VAR=VAL ...
    timeout 10 runuser -u "${SANDBOX_USER}" -- \
        env -u AI_TOOLS_AGENT_EXEC -u AI_TOOLS_PROJECT_DIR "$@" "${CRUN}" < /dev/null 2>&1
}
# run_crun_print VAR=VAL ... : the shim's print-and-exit form (`--version`), for a case whose refusal sits past
#   the launch-time cache cleanup. That step runs on the host's real caches and state under the production paths,
#   which no automated file touches, and may take the step's bound, longer than this helper's timeout; the print form
#   skips it and still reaches the entrypoint gates before any session.
run_crun_print() {  # VAR=VAL ...
    timeout 10 runuser -u "${SANDBOX_USER}" -- \
        env -u AI_TOOLS_AGENT_EXEC -u AI_TOOLS_PROJECT_DIR "$@" "${CRUN}" --version < /dev/null 2>&1
}

# refused <label> <code> <rc> <output>: the shim must exit non-zero AND name the situation with <code>. The exit status
# is asserted beside the code because a run that printed the refusal and still returned 0 would have gone on to launch
# the session. The label comes FIRST so the code sits in a later argument, which the reference index reads as a citation
# rather than as a second definition of it (messaging.rule.md).
refused() {
    local label="$1" code="$2" rc="$3" out="$4"
    if (( rc == 0 )); then
        fail "${label}: the shim exited 0 where it must refuse: ${out}"
    else
        assert_msg "${code}" "${out}" "${label}"
    fi
}

# (1) A AI_TOOLS_AGENT_EXEC outside the versioned-launcher shape is refused.
out="$(run_crun AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
refused "ai-tools-run refuses a AI_TOOLS_AGENT_EXEC outside the versioned-launcher path" MSG-Z2J9 "${rc}" "${out}"

# (1b) The shim's start (launch.rule.md): the same refusal under a caller's PATH led by recorders named for its
# interpreter and the commands it runs first. Each recorder appends its name to a log the sandbox account writes inside
# a root-owned directory, which root reads as data with a bound. The directory is a fixture inside /opt/ai-tools,
# the account's home, which the account traverses and executes from on every host a session runs on, where /tmp
# and an operator's home need not be, written under the fixture rule (tests.rule.md, ref-section-j9n3) with root the one
# owner. The control runs `id` under the same PATH and must reach its recorder. Any log entry after the shim fails
# the row whatever the shim printed, since a shim holding its interpreter line and lacking its PATH lines reaches
# a planted `stat` at its first gate.
recorder_root=""
recorder_unprotected="$(find_unprotected_path_component /opt/ai-tools 0)"
if [[ -n "${recorder_unprotected}" ]]; then
    fail "ai-tools-run under a planted PATH: another account could replace an entry in ${recorder_unprotected}, so root does not write a fixture through it"
elif ! mk_fixture_dir recorder_root /opt/ai-tools startpath 2>/dev/null || [[ -z "${recorder_root}" ]]; then
    fail "ai-tools-run under a planted PATH: no fixture directory could be made in /opt/ai-tools"
elif [[ -n "$(find_unprotected_path_component "${recorder_root}" 0)" ]]; then
    fail "ai-tools-run under a planted PATH: the fixture ${recorder_root} is not the root-owned directory mktemp made"
else
    # The log alone is handed to the sandbox account. The caller's umask is restored after the row.
    chmod 0755 "${recorder_root}"
    recorder_umask="$(umask)"; umask 077
    recorder_dir="${recorder_root}/bin"; recorder_log="${recorder_root}/record.log"
    recorder_ready=0
    if ! clear_default_acl "${recorder_root}"; then
        fail "ai-tools-run under a planted PATH: the default ACL of ${recorder_root} could not be removed or read, so an entry made in it could be another account's to write"
    elif ! mkdir -- "${recorder_dir}" || ! chmod 0755 "${recorder_dir}" || [[ -n "$(find_unprotected_path_component "${recorder_dir}" 0)" ]]; then
        fail "ai-tools-run under a planted PATH: ${recorder_dir} is not a root-owned directory another account cannot write an entry in"
    else
        recorder_ready=1
    fi
    if (( recorder_ready )); then
        for name in bash env id stat date logger mktemp; do
            printf '#!/bin/sh\nprintf "%%s\\n" %s >> "%s"\nexit 97\n' "${name}" "${recorder_log}" > "${recorder_dir}/${name}"
            chmod 0755 "${recorder_dir}/${name}"
        done
        # reset_recorder_log: an empty log the sandbox account appends to. read_recorder_log: set recorder_reached
        # to the log's entries on one line, the first 4 KiB alone, and to `<unreadable>` where the log is not a regular
        # file.
        reset_recorder_log() {
            rm -f -- "${recorder_log}"; : > "${recorder_log}"
            chown "${SANDBOX_USER}" "${recorder_log}"; chmod 0644 "${recorder_log}"
        }
        read_recorder_log() {
            recorder_reached='<unreadable> '
            [[ -f "${recorder_log}" && ! -L "${recorder_log}" ]] || return 0
            recorder_reached="$(head -c 4096 -- "${recorder_log}" | tr '\n' ' ')" || recorder_reached='<unreadable> '
        }
        reset_recorder_log
        timeout 10 runuser -u "${SANDBOX_USER}" -- env PATH="${recorder_dir}:/usr/bin:/bin" id > /dev/null 2>&1 < /dev/null || true
        read_recorder_log
        if [[ "${recorder_reached}" != 'id ' ]]; then
            fail "control: a command run as ${SANDBOX_USER} under the planted PATH did not reach the planted id (reached: ${recorder_reached:-no recorder}), so the shim's run under it is not driven"
        else
            pass "control: a command run as ${SANDBOX_USER} under the planted PATH runs the planted id"
            reset_recorder_log
            out="$(run_crun PATH="${recorder_dir}:/usr/bin:/bin" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
            read_recorder_log
            if [[ -n "${recorder_reached}" ]]; then
                fail "ai-tools-run under a planted PATH ran the caller's ${recorder_reached}(exit ${rc})"
            elif (( rc != 0 )) && ! grep -qx 'MSG-Z2J9' <<<"${out}" && { grep -qxE 'MSG-(Z9C8|V3Q5|H4E2)' <<<"${out}" \
                    || grep -qE 'is not root-owned or is writable|must run as|ai-ops operators group|no agent is enabled|enabled agents could not be resolved' <<<"${out}"; }; then
                skip "ai-tools-run under a planted PATH" "it ran no planted command and refused at a gate ahead of the executable check: $(head -n 3 <<<"${out}" | tr '\n' ' ')"
            else
                refused "ai-tools-run under a planted PATH runs no planted command and refuses at the executable check" MSG-Z2J9 "${rc}" "${out}"
            fi
        fi
    fi
    umask "${recorder_umask}"
fi

# (2) A correctly-shaped AI_TOOLS_AGENT_EXEC carrying '/../' is refused by the traversal guard.
out="$(run_crun AI_TOOLS_AGENT_EXEC="/opt/ai-tools/.nvm/versions/node/v1.2.3/../bin/${launcher}")" && rc=0 || rc=$?
# By code: the traversal refusal must be the executable's, not the project directory's.
refused "ai-tools-run refuses a AI_TOOLS_AGENT_EXEC with parent-directory references" MSG-N4P3 "${rc}" "${out}"

# (2b) A file this host wrote dated after the system clock refuses the launch ahead of the executable check: the shim
# reads the entrypoint pins among the files it can reach, so a pin directory holding a future-dated record, reached
# through the root-only AI_TOOLS_ENTRYPOINT_PIN_DIR hook, is the fixture. Readable by the sandbox account, which makes
# the read.
clock_pins="$(mktemp -d)"; chmod 0755 "${clock_pins}"
printf 'AGENT=acme\n' > "${clock_pins}/acme"; chmod 0644 "${clock_pins}/acme"; touch -d '+2 days' "${clock_pins}/acme"
out="$(run_crun AI_TOOLS_ENTRYPOINT_PIN_DIR="${clock_pins}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
refused "ai-tools-run refuses while the clock is behind a file this host wrote, before the executable check" MSG-Z9C8 "${rc}" "${out}"
if grep -qF "${clock_pins}/acme" <<<"${out}" && grep -qF 'timedatectl set-time' <<<"${out}" && ! grep -q 'MSG-Z2J9' <<<"${out}"; then
    pass "the clock refusal names the file and the command that sets the clock, and the executable check did not run"
else
    fail "clock refusal: ${out}"
fi
rm -rf "${clock_pins}"

# (3)/(4) With a VALID AI_TOOLS_AGENT_EXEC, a bad AI_TOOLS_PROJECT_DIR is refused before launch. Needs the real
# versioned target (so AI_TOOLS_AGENT_EXEC passes); skip if it cannot be resolved.
real="$(readlink -- "/opt/ai-tools/bin/${launcher}" 2>/dev/null || true)"
if [[ -z "${real}" || "${real}" != /opt/ai-tools/.nvm/versions/node/*/bin/"${launcher}" ]]; then
    skip "ai-tools-run project-dir revalidation" "cannot resolve a valid AI_TOOLS_AGENT_EXEC target"
else
    # (3) A relative AI_TOOLS_PROJECT_DIR is refused.
    out="$(run_crun AI_TOOLS_AGENT_EXEC="${real}" AI_TOOLS_PROJECT_DIR=relative/dir)" && rc=0 || rc=$?
    refused "ai-tools-run refuses a relative AI_TOOLS_PROJECT_DIR" MSG-D2A4 "${rc}" "${out}"

    # (4) A non-existent AI_TOOLS_PROJECT_DIR is refused.
    out="$(run_crun AI_TOOLS_AGENT_EXEC="${real}" AI_TOOLS_PROJECT_DIR=/nonexistent/ai-tools-test-xyz)" && rc=0 || rc=$?
    refused "ai-tools-run refuses a non-existent AI_TOOLS_PROJECT_DIR" MSG-F8V8 "${rc}" "${out}"

    # (5) A real, executable binary sitting in the SAME versioned bin directory is refused because no enabled agent
    # manifest claims that launcher. The manifest allowlist is what carries that: a path-shape check alone accepts
    # anything the sandbox account can drop beside the launcher, which would start a confined session under the sudo
    # grant.
    node_bin="${real%/*}/node"
    if [[ ! -x "${node_bin}" ]]; then
        skip "ai-tools-run unclaimed-launcher refusal" "no sibling binary to probe at ${node_bin}"
    else
        out="$(run_crun AI_TOOLS_AGENT_EXEC="${node_bin}")" && rc=0 || rc=$?
        refused "ai-tools-run refuses a launcher no enabled agent manifest claims" MSG-A3H6 "${rc}" "${out}"
    fi

    # (6) The version component must be an exact semver directory, not any directory name.
    out="$(run_crun AI_TOOLS_AGENT_EXEC="/opt/ai-tools/.nvm/versions/node/evil/bin/${launcher}")" && rc=0 || rc=$?
    refused "ai-tools-run refuses a non-semver version directory (the same shape refusal)" MSG-Z2J9 "${rc}" "${out}"

    # (7) Containment across the symlink. Shape validation matches the launcher PATH; what execve transitions on is
    # what that path RESOLVES to, and a string match cannot follow a link. A launcher that is correctly shaped
    # and claimed by an enabled manifest, but whose target lands outside its own version directory, must be refused --
    # otherwise a repointed link starts a session on a binary the toolchain never installed.
    #
    # Probed in a THROWAWAY version directory (v0.0.1), never the live one: the shim only needs the path to be
    # semver-shaped, and writing into the active tree is what this file's header rules out. Removed on exit whichever
    # way this test ends.
    #
    # This is the one fixture that cannot carry the harness's `.ai-tools-test-*` name: the shim accepts an entrypoint
    # only at a bare `v<major>.<minor>.<patch>` directory, so the residue sweep (tests/lib/residue.sh) lists this exact
    # path by name instead. Node shipped no such version, so only this test creates it -- which is why one already
    # present is a FAILURE (a teardown that did not run, on a host the sweep has not cleaned) and not a case to skip:
    # skipping would let residue silently cost the coverage.
    fake_version_dir="/opt/ai-tools/.nvm/versions/node/v0.0.1"
    if [[ -e "${fake_version_dir}" ]]; then
        fail "${fake_version_dir} already exists -- residue of an earlier run; run \`tests/run.sh residue\` (the sweep removes it) and rerun"
    else
        _cleanup+=("${fake_version_dir}")
        mkdir -p "${fake_version_dir}/bin"
        # Escapes the version root: a real, executable target the shim must still refuse.
        ln -sfn /bin/sh "${fake_version_dir}/bin/${launcher}"
        chown -R "${SANDBOX_USER}" "${fake_version_dir}" 2>/dev/null || true
        out="$(run_crun AI_TOOLS_AGENT_EXEC="${fake_version_dir}/bin/${launcher}")" && rc=0 || rc=$?
        refused "ai-tools-run refuses a launcher resolving outside its own version directory" MSG-D7A7 "${rc}" "${out}"
        rm -rf "${fake_version_dir}"
    fi

    # (8) The entrypoint pin. This is the feature's actual security guarantee -- a binary that does not match
    # the checksum its vendor signed must not start a session -- and it is the last gate the shim runs, so reaching it
    # needs a VALID executable: every earlier case exits before here.
    #
    # Driven against a THROWAWAY pin directory (AI_TOOLS_ENTRYPOINT_PIN_DIR, a root-only test hook like
    # AI_TOOLS_ALLOWLIST: sudo strips it and the handback daemon execs with its own environment, so only a root caller
    # that sets it and execs the shim directly can redirect it). The production pin is never read, written,
    # or invalidated -- which matters more here than elsewhere, since corrupting the real one would refuse every launch
    # on this host. mktemp, not a fixed name under /tmp: this runs as root in a world-writable directory,
    # where a predictable path is one another user can pre-create or symlink. 0755 because the shim reads the pin
    # AS the sandbox account, which must traverse in.
    #
    # The pin gate is the last one the shim runs, so it is reached only through a label preflight that accepts
    # the entrypoint; on a host where it does not, the preflight answers first and these cases would assert the wrong
    # refusal.
    mapfile -t ready < <(ready_launchers)
    if (( ${#ready[@]} == 0 )); then
        skip_entrypoint_unready "ai-tools-run pin refusals (verified and observed tiers)"
    else
        pin_dir="$(mktemp -d)"
        _cleanup+=("${pin_dir}")
        chmod 0755 "${pin_dir}"
        # (7b) Under AI_TOOLS_REQUIRE_SELINUX, a Boolean the declaration names and the loaded policy does not have is
        # an input the launch cannot read: the shim refuses as unattested, names that Boolean, and prints the remedy
        # for a Boolean rather than a package install. The conf is the host's own with the two keys replaced, root-owned
        # and readable by the sandbox account, reached through AI_TOOLS_OPERATOR_CONF; a mismatching pin stays in place
        # so a run that somehow passed the attestation still refuses before systemd-run. The attestation sits behind
        # the mode check, so a host not Enforcing answers the requirement on the mode first, and skips here.
        IFS=$'\t' read -r att_agent att_launcher <<<"${ready[0]}"
        att_exec="$(readlink -- "/opt/ai-tools/bin/${att_launcher}" 2>/dev/null || true)"
        if [[ "$(getenforce 2>/dev/null || true)" != Enforcing ]]; then
            skip "ai-tools-run unattested refusal" "SELinux is not Enforcing here, so the requirement is answered on the mode first"
        else
            att_conf_dir="$(mktemp -d)"; _cleanup+=("${att_conf_dir}"); chmod 0755 "${att_conf_dir}"
            grep -vE '^[[:space:]]*AI_TOOLS_(REQUIRE_SELINUX|SELINUX_BOOLEANS)=' /etc/ai-tools/operator.conf \
                > "${att_conf_dir}/operator.conf" || true
            printf 'AI_TOOLS_REQUIRE_SELINUX=yes\nAI_TOOLS_SELINUX_BOOLEANS=[nis_enabled=off, domain_can_mmap_files=off, domain_can_write_kmsg=off, ai_tools_test_absent_boolean=off]\n' \
                >> "${att_conf_dir}/operator.conf"
            chmod 0644 "${att_conf_dir}/operator.conf"
            printf 'AGENT=%s\nVERSION=0.0.0\nSHA256=%064d\nVERIFIED=1970-01-01T00:00:00Z\n' "${att_agent}" 0 \
                > "${pin_dir}/${att_agent}"
            chmod 0644 "${pin_dir}/${att_agent}"
            out="$(run_crun AI_TOOLS_AGENT_EXEC="${att_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}" \
                            AI_TOOLS_OPERATOR_CONF="${att_conf_dir}/operator.conf")" && rc=0 || rc=$?
            if (( rc == 0 )); then
                fail "the shim exited 0 under a requirement it could not attest: ${out}"
            elif grep -q 'MSG-A7E7' <<<"${out}"; then
                if grep -qF 'the ai_tools_test_absent_boolean Boolean' <<<"${out}" && grep -qF 'getsebool -a' <<<"${out}" \
                        && ! grep -qF 'dnf install libselinux-utils' <<<"${out}"; then
                    pass "ai-tools-run refuses a required launch over a Boolean the policy lacks, names it, and prints the Boolean remedy alone (${att_agent})"
                else
                    fail "the unattested refusal does not name the Boolean with its remedy: ${out}"
                fi
            elif grep -qE 'MSG-Z5M5|MSG-P3P8' <<<"${out}"; then
                pass "ai-tools-run refuses the required launch on a definite attestation fault this host carries, which outranks the unread Boolean (${att_agent})"
            else
                fail "the required launch was refused ahead of the attestation: ${out}"
            fi
            rm -f -- "${pin_dir:?}/${att_agent}"
        fi
        for entry in "${ready[@]}"; do
            IFS=$'\t' read -r pin_agent pin_launcher <<<"${entry}"
            pin_exec="$(readlink -- "/opt/ai-tools/bin/${pin_launcher}" 2>/dev/null || true)"
            # On a host without SELinux confinement under AI_TOOLS_REQUIRE_SELINUX the verdict refuses ahead of the pin.
            if is_required_dac_only_host; then
                out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}")" && rc=0 || rc=$?
                refused "ai-tools-run refuses every launch on a host the requirement finds without confinement (${pin_agent})" \
                    MSG-W2G6 "${rc}" "${out}"
                skip "ai-tools-run pin mismatch (${pin_agent})" "the DAC-only refusal precedes the pin on this host -- see MSG-W2G6"
                continue
            fi
            # A well-formed pin for a checksum this entrypoint cannot have: the shape is valid, so the refusal comes
            # from the COMPARISON rather than from the reader rejecting a malformed record.
            printf 'AGENT=%s\nVERSION=0.0.0\nSHA256=%064d\nVERIFIED=1970-01-01T00:00:00Z\n' "${pin_agent}" 0 \
                > "${pin_dir}/${pin_agent}"
            chmod 0644 "${pin_dir}/${pin_agent}"
            # The print form: the pin gate sits past the cache cleanup, which a session launch would run on the host's
            # real caches here.
            out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}")" && rc=0 || rc=$?
            refused "ai-tools-run refuses an entrypoint that does not match its pin (${pin_agent})" MSG-H7S2 "${rc}" "${out}"

            # The same refusal against an OBSERVED pin. The tier decides what the pin CLAIMS, never whether a mismatch
            # refuses: a host whose agent has no vendor manifest is covered against a change to its binary, which is
            # the whole reason the weaker tier is worth writing. The pin this case starts from carries no KIND
            # (the shape every pin had before the tier existed), so this case is the one that would regress
            # if the launch gate ever started reading the tier.
            printf 'AGENT=%s\nVERSION=0.0.0\nSHA256=%064d\nKIND=observed\nVERIFIED=1970-01-01T00:00:00Z\n' \
                "${pin_agent}" 0 > "${pin_dir}/${pin_agent}"
            out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}")" && rc=0 || rc=$?
            refused "ai-tools-run refuses a mismatch against an observed pin too (${pin_agent})" MSG-H7S2 "${rc}" "${out}"
            # And the refusal names the tier it read, so an operator is not sent looking for a vendor signature behind
            # a pin root recorded by hashing what was installed.
            if grep -q 'root recorded' <<<"${out}"; then
                pass "the refusal names the observed tier's claim rather than a vendor signature (${pin_agent})"
            else
                fail "the refusal over an observed pin still claims a vendor signed the checksum (${pin_agent}): ${out}"
            fi

            # A release-unverified mark whose checksum is this entrypoint's: the launch refuses under the wording
            # for an unverified release. Two controls keep the tamper wording, so a refusal that never read the mark,
            # or read it without the bytes, cannot pass as this one: the same mark naming other bytes, and a mark
            # of another reason. The fixture directory moves through the library's own default, which the shim inherits
            # from this environment as it does the pin directory.
            stale_dir="$(mktemp -d)"
            _cleanup+=("${stale_dir}")
            chmod 0755 "${stale_dir}"
            pin_exec_sha256="$(sha256sum -- "$(readlink -f -- "${pin_exec}")" 2>/dev/null || true)"
            pin_exec_sha256="${pin_exec_sha256%% *}"
            printf 'AGENT=%s\nVERSION=0.0.0\nSHA256=%064d\nVERIFIED=1970-01-01T00:00:00Z\n' "${pin_agent}" 0 \
                > "${pin_dir}/${pin_agent}"
            # stale_fixture <reason> <sha256> : the mark a reconcile files, at installed release 0.0.1.
            stale_fixture() {
                printf 'AGENT=%s\nSTATE=stale\nVERSION=0.0.1\nREASON=%s\nDETECTED=1970-01-01T00:00:00Z\nSHA256=%s\n' \
                    "${pin_agent}" "$1" "$2" > "${stale_dir}/${pin_agent}"
                chmod 0644 "${stale_dir}/${pin_agent}"
            }
            if [[ ! "${pin_exec_sha256}" =~ ^[0-9a-f]{64}$ ]]; then
                fail "could not hash the entrypoint ${pin_exec} for the unverified-release case (${pin_agent})"
            else
                stale_fixture release-unverified "${pin_exec_sha256}"
                out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}" \
                                      AI_TOOLS_ENTRYPOINT_STALE_DIR="${stale_dir}")" && rc=0 || rc=$?
                refused "ai-tools-run refuses an unverified release over the previous release's pin (${pin_agent})" \
                    MSG-P9G4 "${rc}" "${out}"
                if grep -qF 'release 0.0.0' <<<"${out}" && grep -qF 'release 0.0.1' <<<"${out}"; then
                    pass "the unverified-release refusal names the pinned and the installed release (${pin_agent})"
                else
                    fail "the unverified-release refusal does not name both releases (${pin_agent}): ${out}"
                fi
                stale_fixture release-unverified "$(printf '%064d' 1)"
                out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}" \
                                      AI_TOOLS_ENTRYPOINT_STALE_DIR="${stale_dir}")" && rc=0 || rc=$?
                refused "control: a mark naming other bytes keeps the tamper refusal (${pin_agent})" MSG-H7S2 "${rc}" "${out}"
                stale_fixture signature-mismatch "${pin_exec_sha256}"
                out="$(run_crun_print AI_TOOLS_AGENT_EXEC="${pin_exec}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}" \
                                      AI_TOOLS_ENTRYPOINT_STALE_DIR="${stale_dir}")" && rc=0 || rc=$?
                refused "control: a mark of another reason keeps the tamper refusal (${pin_agent})" MSG-H7S2 "${rc}" "${out}"
            fi
            rm -f -- "${pin_dir:?}/${pin_agent}" "${stale_dir:?}/${pin_agent}"
        done
    fi

    # The complementary property -- an UNPINNED entrypoint must NOT be refused, or an air-gapped host would stop
    # launching -- is deliberately NOT driven here. No other part of that run is invalid, so the shim would go
    # on to start a real session, which this file's design forbids. It is covered where it does not cost a session:
    # the pure verdict returns `unpinned` rather than `mismatch` (tests/unit/entrypoint-verify.sh), and only `mismatch`
    # reaches the refusal.
fi

section "ai-tools-run: a disabled agent's package in the toolchain refuses every launch"

# The shim reads the tree itself (toolchain.lib.sh) for the package of an agent that is installed and not enabled,
# and refuses before it validates the executable, under the code the wrapper defines for the same situation. Driven
# with a fixture manifest directory -- the deployed manifests copied beside one synthetic agent no operator.conf names,
# read through the root-only AI_TOOLS_AGENTS_DIR hook -- and that agent's package planted in the throwaway v0.0.1
# version directory the containment case (7) uses and removes (the residue sweep lists it by name). The control runs
# the same command with the package gone and asserts the NEXT refusal, so a refusal that never read the tree cannot pass
# as this one.
if [[ -e "${fake_version_dir:-/opt/ai-tools/.nvm/versions/node/v0.0.1}" ]]; then
    fail "/opt/ai-tools/.nvm/versions/node/v0.0.1 already exists -- residue of an earlier case; run \`tests/run.sh residue\` and rerun"
else
    [[ -n "${TESTDIR:-}" ]] || mktestdir
    residue_agents="${TESTDIR}/agents.d"
    mkdir -m 0755 "${residue_agents}"
    cp /usr/local/lib/ai-tools/agents.d/*.conf "${residue_agents}/" 2>/dev/null || true
    # A plain basename, not the harness's fixture name: the manifest lives in the testdir, and the resolver's `*.conf`
    # glob does not match a dotfile.
    residue_agent="residue-agent"
    residue_package="@ai-tools-test/${residue_agent}"
    printf 'npm_package=%s\nlauncher=%s\ndefault_enable=no\n' "${residue_package}" "${residue_agent}" \
        > "${residue_agents}/${residue_agent}.conf"
    chmod 0644 "${residue_agents}"/*.conf
    residue_version_dir="/opt/ai-tools/.nvm/versions/node/v0.0.1"
    _cleanup+=("${residue_version_dir}")
    mkdir -p "${residue_version_dir}/lib/node_modules/${residue_package}"
    chown -R "${SANDBOX_USER}" "${residue_version_dir}" 2>/dev/null || true
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    read_back="$(env AI_TOOLS_AGENTS_DIR="${residue_agents}" bash -c \
        'source /usr/local/lib/ai-tools/providers.lib.sh && ai_tools_providers__list_installed_agents' 2>/dev/null | cut -f1 | grep -cx "${residue_agent}" || true)"
    if [[ "${read_back}" != 1 ]]; then
        fail "the fixture manifest does not read back through the resolver, so the residue case cannot be driven"
    else
        out="$(run_crun AI_TOOLS_AGENTS_DIR="${residue_agents}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
        refused "ai-tools-run refuses every launch while a disabled agent's package is in the toolchain" MSG-H4E2 "${rc}" "${out}"
        if grep -q "${residue_agent}" <<<"${out}" && grep -q 'system bootstrap' <<<"${out}"; then
            pass "the refusal names the agent and the provisioning run that removes its package"
        else
            fail "the refusal does not name the agent and the bootstrap command: $(head -c 300 <<<"${out}" | tr '\n' '|')"
        fi
        rm -rf "${residue_version_dir}"
        out="$(run_crun AI_TOOLS_AGENTS_DIR="${residue_agents}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
        refused "with the package gone the same launch reaches the executable check instead" MSG-Z2J9 "${rc}" "${out}"
    fi
    rm -rf "${residue_version_dir}"
fi

section "ai-tools-run: an entrypoint and a pin the sandbox account cannot compare refuse at every setting"

# On a DAC-only host the sandbox account owns its toolchain, so it can rewrite an entrypoint and set it 0111: the launch
# would then skip the comparison that reads a mismatch. The shim refuses `unreadable` under MSG-G5R6 whatever
# AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY says. The fixture is a copy of /usr/bin/true at the path the first ready agent's
# entrypoint takes under its version directory, mirrored into the throwaway v0.0.1 that the containment case (7)
# and the residue section use and remove, so the agent's declared file-context rule covers it; it is root-owned,
# so the mode alone keeps the account out, and no case reaches an exec of it. The control runs the readable fixture
# under a mismatching pin and must reach MSG-H7S2, which shows the shim reaches the pin gate on this fixture. The pin
# and stale-mark directories are throwaways.
mapfile -t pin_gate_ready < <(ready_launchers)
pin_gate_version_dir=/opt/ai-tools/.nvm/versions/node/v0.0.1
if (( ${#pin_gate_ready[@]} == 0 )); then
    skip_entrypoint_unready "ai-tools-run refusal of an entrypoint the account cannot hash"
elif is_required_dac_only_host; then
    skip "ai-tools-run refusal of an entrypoint the account cannot hash" \
        "the DAC-only refusal precedes the pin on this host -- see MSG-W2G6"
elif [[ -e "${pin_gate_version_dir}" || -L "${pin_gate_version_dir}" ]]; then
    fail "${pin_gate_version_dir} already exists -- residue of an earlier case; run \`tests/run.sh residue\` and rerun"
else
    [[ -n "${TESTDIR:-}" ]] || mktestdir
    IFS=$'\t' read -r pin_gate_agent pin_gate_launcher <<<"${pin_gate_ready[0]}"
    pin_gate_link="$(readlink -- "/opt/ai-tools/bin/${pin_gate_launcher}" 2>/dev/null || true)"
    pin_gate_real="$(readlink -f -- "/opt/ai-tools/bin/${pin_gate_launcher}" 2>/dev/null || true)"
    pin_gate_source_dir="${pin_gate_link%/bin/*}"
    pin_gate_relative="${pin_gate_real#"${pin_gate_source_dir}/"}"
    pin_gate_entrypoint="${pin_gate_version_dir}/${pin_gate_relative}"
    pin_gate_launcher_path="${pin_gate_version_dir}/bin/${pin_gate_launcher}"
    _cleanup+=("${pin_gate_version_dir}")
    # Under umask 022, so each directory `install -d` creates on the way is one the sandbox account traverses.
    (
        umask 022
        install -d -m 0755 -o root -g root "${pin_gate_version_dir}/bin" "${pin_gate_entrypoint%/*}"
        install -m 0755 -o root -g root /usr/bin/true "${pin_gate_entrypoint}"
        ln -s "${pin_gate_entrypoint}" "${pin_gate_launcher_path}"
    )
    [[ "$(getenforce 2>/dev/null || true)" == Enforcing ]] && restorecon -F "${pin_gate_entrypoint}" 2>/dev/null
    pin_gate_entrypoint_sha256="$(sha256sum -- "${pin_gate_entrypoint}")"
    pin_gate_entrypoint_sha256="${pin_gate_entrypoint_sha256%% *}"
    pin_gate_pin_dir="$(mktemp -d)"; _cleanup+=("${pin_gate_pin_dir}"); chmod 0755 "${pin_gate_pin_dir}"
    pin_gate_stale_dir="$(mktemp -d)"; _cleanup+=("${pin_gate_stale_dir}"); chmod 0755 "${pin_gate_stale_dir}"
    pin_gate_conf_dir="$(mktemp -d)"; _cleanup+=("${pin_gate_conf_dir}"); chmod 0755 "${pin_gate_conf_dir}"
    for setting in no yes; do
        grep -vE '^[[:space:]]*AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY=' /etc/ai-tools/operator.conf \
            > "${pin_gate_conf_dir}/require-${setting}.conf" || true
        printf 'AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY=%s\n' "${setting}" >> "${pin_gate_conf_dir}/require-${setting}.conf"
        chmod 0644 "${pin_gate_conf_dir}/require-${setting}.conf"
    done
    # write_pin_fixture <sha256> : the agent's pin in the throwaway directory.
    write_pin_fixture() {
        printf 'AGENT=%s\nVERSION=0.0.1\nSHA256=%s\nVERIFIED=1970-01-01T00:00:00Z\n' "${pin_gate_agent}" "$1" \
            > "${pin_gate_pin_dir}/${pin_gate_agent}"
        chmod 0644 "${pin_gate_pin_dir}/${pin_gate_agent}"
    }
    # run_pin_gate_fixture <setting> : the print form over the fixture launcher with the requirement at <setting>.
    run_pin_gate_fixture() {
        run_crun_print AI_TOOLS_AGENT_EXEC="${pin_gate_launcher_path}" \
            AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_gate_pin_dir}" AI_TOOLS_ENTRYPOINT_STALE_DIR="${pin_gate_stale_dir}" \
            AI_TOOLS_OPERATOR_CONF="${pin_gate_conf_dir}/require-$1.conf"
    }
    if [[ -z "${pin_gate_real}" || "${pin_gate_relative}" == "${pin_gate_real}" \
          || "$(stat -c '%a %U' -- "${pin_gate_entrypoint}" 2>/dev/null)" != "755 root" \
          || "$(readlink -f -- "${pin_gate_launcher_path}")" != "${pin_gate_entrypoint}" \
          || ! "${pin_gate_entrypoint_sha256}" =~ ^[0-9a-f]{64}$ ]]; then
        fail "setup: the fixture entrypoint ${pin_gate_entrypoint} is not a root-owned 0755 file the fixture launcher resolves to (from ${pin_gate_real:-an unresolved launcher})"
    else
        write_pin_fixture "$(printf '%064d' 0)"
        out="$(run_pin_gate_fixture no)" && rc=0 || rc=$?
        refused "control: the readable fixture under a mismatching pin reaches the pin gate (${pin_gate_agent})" \
            MSG-H7S2 "${rc}" "${out}"
        pin_gate_mismatch_out="${out}"
        write_pin_fixture "${pin_gate_entrypoint_sha256}"
        chmod 0111 "${pin_gate_entrypoint}"
        if runuser -u "${SANDBOX_USER}" -- test -r "${pin_gate_entrypoint}"; then
            fail "setup: the sandbox account reads ${pin_gate_entrypoint} at $(stat -c '%a' -- "${pin_gate_entrypoint}")"
        else
            for setting in no yes; do
                out="$(run_pin_gate_fixture "${setting}")" && rc=0 || rc=$?
                refused "ai-tools-run refuses a pinned entrypoint the account cannot read, requirement ${setting} (${pin_gate_agent})" \
                    MSG-G5R6 "${rc}" "${out}"
                [[ "${setting}" == no ]] && pin_gate_unreadable_out="${out}"
            done
            # Both refusals end with the replacement the library composes from the real entrypoint path and the agent's
            # npm_package, read here from the manifest: the removal of that package directory run as the sandbox
            # account, between ending the sessions and the provisioning command. An entrypoint outside the package tree
            # takes the provisioning command alone.
            if ! declare -F ai_tools_providers__read_agent_manifest_field >/dev/null 2>&1; then
                fail "setup: the provider resolver did not load, so the agent's npm_package cannot be read"
            else
                pin_gate_npm_package="$(ai_tools_providers__read_agent_manifest_field "${pin_gate_agent}" npm_package \
                    2>/dev/null || true)"
                if [[ "${pin_gate_relative}" == lib/node_modules/* && -n "${pin_gate_npm_package}" ]]; then
                    printf -v pin_gate_package_dir '%q' "${pin_gate_version_dir}/lib/node_modules/${pin_gate_npm_package}"
                    pin_gate_replacement="End every running session first -- let each finish, or stop them all:
  atr stop
  sudo -u ${SANDBOX_USER} rm -rf -- ${pin_gate_package_dir}
  atr admin system bootstrap"
                else
                    pin_gate_replacement="  atr admin system bootstrap"
                fi
                check_replacement "mismatch ends with the replacement of ${pin_gate_agent}'s package directory, removed as ${SANDBOX_USER}" \
                    "${pin_gate_mismatch_out}" "${pin_gate_replacement}"
                check_replacement "unreadable ends with the same replacement (${pin_gate_agent})" \
                    "${pin_gate_unreadable_out:-}" "${pin_gate_replacement}"
            fi
        fi
        # A pin present and not read by the account: the launch cannot tell it from a pin that would read a mismatch,
        # so it refuses under MSG-X8E4 at every setting, where reading it as absent would start an unpinned session.
        # The fixture entrypoint is readable again, so the pin alone decides.
        chmod 0755 "${pin_gate_entrypoint}"
        write_pin_fixture "${pin_gate_entrypoint_sha256}"
        chmod 0600 "${pin_gate_pin_dir}/${pin_gate_agent}"
        if runuser -u "${SANDBOX_USER}" -- test -r "${pin_gate_pin_dir}/${pin_gate_agent}"; then
            fail "setup: the sandbox account reads the pin at $(stat -c '%a %U' -- "${pin_gate_pin_dir}/${pin_gate_agent}")"
        else
            for setting in no yes; do
                out="$(run_pin_gate_fixture "${setting}")" && rc=0 || rc=$?
                refused "ai-tools-run refuses a pin the account cannot read, requirement ${setting} (${pin_gate_agent})" \
                    MSG-X8E4 "${rc}" "${out}"
            done
        fi
        rm -f -- "${pin_gate_pin_dir:?}/${pin_gate_agent}"
        ln -s "${pin_gate_pin_dir}/absent-target" "${pin_gate_pin_dir}/${pin_gate_agent}"
        if [[ -L "${pin_gate_pin_dir}/${pin_gate_agent}" && ! -e "${pin_gate_pin_dir}/${pin_gate_agent}" ]]; then
            out="$(run_pin_gate_fixture no)" && rc=0 || rc=$?
            refused "ai-tools-run refuses a pin that is a dangling symlink, which is present and not absent (${pin_gate_agent})" \
                MSG-X8E4 "${rc}" "${out}"
        else
            fail "setup: ${pin_gate_pin_dir}/${pin_gate_agent} is not a dangling symlink"
        fi
        rm -f -- "${pin_gate_pin_dir:?}/${pin_gate_agent}"

        # A verifier that does not load: a copy of the installed shim whose library line alone names a root-owned copy
        # of the installed library tree, from which entrypoint-verify.lib.sh is then removed. The launch refuses
        # under MSG-G7N3 at every setting. The control runs the same copy with the library present under a mismatching
        # pin and must reach MSG-H7S2. The copy executes from a fixture inside /opt/ai-tools, written under the fixture
        # rule (tests.rule.md, ref-section-j9n3) with root the one owner.
        verifier_load_fixture_root=""
        verifier_load_fixture_line='readonly AI_TOOLS_RUN__LIB_DIR="/usr/local/lib/ai-tools"'
        if [[ -n "$(find_unprotected_path_component /opt/ai-tools 0)" ]]; then
            fail "the verifier-load case: another account could replace an entry in /opt/ai-tools, so root does not write a fixture through it"
        elif ! mk_fixture_dir verifier_load_fixture_root /opt/ai-tools verifierload 2>/dev/null || [[ -z "${verifier_load_fixture_root}" ]] \
                || [[ -n "$(find_unprotected_path_component "${verifier_load_fixture_root}" 0)" ]]; then
            fail "the verifier-load case: no root-owned fixture directory could be made in /opt/ai-tools"
        elif ! clear_default_acl "${verifier_load_fixture_root}"; then
            fail "the verifier-load case: the default ACL of ${verifier_load_fixture_root} could not be removed or read"
        elif [[ "$(grep -cxF "${verifier_load_fixture_line}" "${CRUN}")" != 1 ]]; then
            fail "the verifier-load case: the installed shim does not hold the line ${verifier_load_fixture_line} once"
        else
            chmod 0755 "${verifier_load_fixture_root}"
            verifier_load_fixture_umask="$(umask)"; umask 022
            cp -a /usr/local/lib/ai-tools "${verifier_load_fixture_root}/lib"
            awk -v from="${verifier_load_fixture_line}" -v to="readonly AI_TOOLS_RUN__LIB_DIR=\"${verifier_load_fixture_root}/lib\"" \
                '$0 == from { print to; next } { print }' "${CRUN}" > "${verifier_load_fixture_root}/ai-tools-run"
            chmod 0755 "${verifier_load_fixture_root}/ai-tools-run"
            umask "${verifier_load_fixture_umask}"
            # run_verifier_load_fixture <setting> : the print form of the copy over the fixture launcher.
            run_verifier_load_fixture() {
                timeout 10 runuser -u "${SANDBOX_USER}" -- env -u AI_TOOLS_AGENT_EXEC -u AI_TOOLS_PROJECT_DIR \
                    AI_TOOLS_AGENT_EXEC="${pin_gate_launcher_path}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_gate_pin_dir}" \
                    AI_TOOLS_ENTRYPOINT_STALE_DIR="${pin_gate_stale_dir}" \
                    AI_TOOLS_OPERATOR_CONF="${pin_gate_conf_dir}/require-$1.conf" \
                    "${verifier_load_fixture_root}/ai-tools-run" --version < /dev/null 2>&1
            }
            # The library tree keeps the installed one's owner and mode (cp -a); the shim's library gate requires it
            # root-owned and not writable by group or other, so that is what the setup reads back.
            verifier_load_fixture_lib_mode="$(stat -c '%U %a' -- "${verifier_load_fixture_root}/lib" 2>/dev/null || true)"
            if [[ "$(diff "${CRUN}" "${verifier_load_fixture_root}/ai-tools-run" | grep -c '^[<>]')" != 2 \
                  || ! -f "${verifier_load_fixture_root}/lib/entrypoint-verify.lib.sh" \
                  || ! "${verifier_load_fixture_lib_mode}" =~ ^root\ [0-7]*[0145][0145]$ ]]; then
                fail "setup: the shim copy differs from the installed shim in more than its library line, or its library tree (${verifier_load_fixture_lib_mode:-unread}) is not a root-owned copy without group or other write holding the verifier"
            else
                write_pin_fixture "$(printf '%064d' 0)"
                out="$(run_verifier_load_fixture no)" && rc=0 || rc=$?
                refused "control: the shim copy with the verifier present reaches the pin gate (${pin_gate_agent})" \
                    MSG-H7S2 "${rc}" "${out}"
                rm -f -- "${verifier_load_fixture_root}/lib/entrypoint-verify.lib.sh"
                for setting in no yes; do
                    out="$(run_verifier_load_fixture "${setting}")" && rc=0 || rc=$?
                    refused "ai-tools-run refuses a launch whose entrypoint verifier does not load, requirement ${setting} (${pin_gate_agent})" \
                        MSG-G7N3 "${rc}" "${out}"
                done
                rm -f -- "${pin_gate_pin_dir:?}/${pin_gate_agent}"
            fi
        fi
    fi
    rm -rf "${pin_gate_version_dir}"
fi

section "ai-tools-run: a provider name written without its kind prefix refuses every launch"

# The list reader reads a list holding a bare name as empty, so the shim refuses on the item itself, under the code
# the wrapper defines, before it resolves the enabled agents. Driven with a fixture operator.conf through the root-only
# AI_TOOLS_OPERATOR_CONF hook; the control names this host's enabled agents with the prefix and asserts the NEXT
# refusal, so a refusal that never read the lists cannot pass as this one.
[[ -n "${TESTDIR:-}" ]] || mktestdir
lists_conf="${TESTDIR}/lists-operator.conf"
printf 'AI_TOOLS_AGENTS=[acme]\nAI_TOOLS_FILTERS=[core]\n' > "${lists_conf}"
chmod 0644 "${lists_conf}"
out="$(run_crun AI_TOOLS_OPERATOR_CONF="${lists_conf}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
refused "ai-tools-run refuses every launch while operator.conf names a provider without its kind prefix" MSG-V3Q5 "${rc}" "${out}"
if grep -q 'AI_TOOLS_AGENTS acme' <<<"${out}" && grep -q 'system post-upgrade' <<<"${out}"; then
    pass "the refusal names the bare item and the command that rewrites it"
else
    fail "the refusal does not name the item and post-upgrade: $(head -c 300 <<<"${out}" | tr '\n' '|')"
fi
# An enabled set the resolver could not make refuses under the wrapper's MSG-V4U4 and names the input. The control is
# a set the operator declared empty, which is a choice and not a fault: it keeps its own line, without a code.
printf 'AI_TOOLS_AGENTS=[agent-ai-tools-test-absent]\n' > "${lists_conf}"
out="$(run_crun AI_TOOLS_OPERATOR_CONF="${lists_conf}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
refused "ai-tools-run refuses an enabled set it could not resolve under the wrapper's code" MSG-V4U4 "${rc}" "${out}"
if grep -qF "AI_TOOLS_AGENTS in ${lists_conf} names ai-tools-test-absent" <<<"${out}"; then
    pass "that refusal names the list and the agent no manifest carries"
else
    fail "that refusal does not name the input: $(head -c 300 <<<"${out}" | tr '\n' '|')"
fi
printf 'AI_TOOLS_AGENTS=[]\n' > "${lists_conf}"
out="$(run_crun AI_TOOLS_OPERATOR_CONF="${lists_conf}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
if (( rc != 0 )) && grep -qF 'no agent is enabled on this host' <<<"${out}" && ! grep -qxF MSG-V4U4 <<<"${out}"; then
    pass "control: a set the operator declared empty refuses with its own line and without that code"
else
    fail "control: a declared-empty set: exit ${rc}: $(head -c 300 <<<"${out}" | tr '\n' '|')"
fi
enabled_items=""
while IFS=$'\t' read -r enabled_name _; do
    [[ -n "${enabled_name}" ]] && enabled_items+="${enabled_items:+, }agent-${enabled_name}"
done < <(bash -c 'source /usr/local/lib/ai-tools/providers.lib.sh && ai_tools_providers__list_enabled_agents' 2>/dev/null)
if [[ -z "${enabled_items}" ]]; then
    skip "the migrated control" "no agent is enabled on this host"
else
    printf 'AI_TOOLS_AGENTS=[%s]\n' "${enabled_items}" > "${lists_conf}"
    out="$(run_crun AI_TOOLS_OPERATOR_CONF="${lists_conf}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
    refused "with the list migrated the same launch reaches the executable check instead" MSG-Z2J9 "${rc}" "${out}"
    # An AI_TOOLS_INTEGRATIONS list the grammar refuses refuses the launch under the wrapper's MSG-V4Z6, ahead
    # of the same executable check; the migrated file above, which carries no integration list, is the control.
    printf 'AI_TOOLS_AGENTS=[%s]\nAI_TOOLS_INTEGRATIONS=[integration-widget\n' "${enabled_items}" > "${lists_conf}"
    out="$(run_crun AI_TOOLS_OPERATOR_CONF="${lists_conf}" AI_TOOLS_AGENT_EXEC=/bin/sh)" && rc=0 || rc=$?
    refused "ai-tools-run refuses every launch while AI_TOOLS_INTEGRATIONS is a list the grammar refuses" MSG-V4Z6 \
        "${rc}" "${out}"
fi

# An AI_TOOLS_FILTERS list the grammar refuses does not refuse the launch: filtering is off for the session,
# and the shim writes one journal warning. Driving a launch would leave the line in the host's journal, so the shim's
# block is read out of the installed file and run with `audit` printing its message, over a fixture operator.conf;
# a valid list is the control, which prints nothing.
crun_filters_block="$(awk '/^if ai_tools_providers__is_list_invalid AI_TOOLS_FILTERS; then$/ { inside = 1 } inside { print } inside && /^fi$/ { exit }' "${CRUN}")"
if [[ -z "${crun_filters_block}" ]]; then
    fail "ai-tools-run's filter-list warning is not where this reads it -- an installed shim older than this checkout reads this way until a reinstall"
else
    # crun_filters_warning <list> : what the block writes for an operator.conf holding AI_TOOLS_FILTERS=<list>.
    crun_filters_warning() {
        printf 'AI_TOOLS_FILTERS=%s\n' "$1" > "${lists_conf}"; chmod 0644 "${lists_conf}"
        # shellcheck disable=SC2016  # the inner shell expands these
        env -i PATH=/usr/bin:/bin AI_TOOLS_OPERATOR_CONF="${lists_conf}" /usr/bin/bash -c 'set -euo pipefail
            source /usr/local/lib/ai-tools/providers.lib.sh
            audit() { printf "%s: %s\n" "$1" "$2"; }
            eval "$1"' _ "${crun_filters_block}" 2>&1 || true
    }
    crun_filters_valid="$(crun_filters_warning '[filter-base]')"
    if [[ -n "${crun_filters_valid}" ]]; then
        fail "control: a valid AI_TOOLS_FILTERS list wrote '${crun_filters_valid}'"
    else
        pass "control: a valid AI_TOOLS_FILTERS list writes no warning"
        crun_filters_refused="$(crun_filters_warning '[filter-base')"
        [[ "${crun_filters_refused}" == "warning: AI_TOOLS_FILTERS in ${lists_conf} is not a valid list, so command filtering is off for this session"* ]] \
            && pass "an AI_TOOLS_FILTERS list the grammar refuses writes one journal warning, and the launch goes on" \
            || fail "a refused AI_TOOLS_FILTERS list wrote '${crun_filters_refused}'"
    fi
fi

fi  # provisioned agent

section "ai-tools-run: the pin gate, run from the installed shim's text"

# Only `ok` and `unpinned` start a session, each at the status the library's contract gives it, and every other verdict
# refuses. No live run returns a token the library does not have, so the gate itself is run: the installed shim's text
# from its status check to the end of the pin case, under a probe whose stubs stand in for the readers it calls
# and whose `refuse` prints the code and exits 1. Each verdict and status the case must refuse is driven beside the two
# that start a session.
gate_text="$(awk '/^case "\$\{entrypoint_pin_verdict\}:\$\{entrypoint_pin_status\}" in$/ { inside = 1 }
                  inside { print }
                  inside && /^esac$/ && ++closed == 2 { exit }' "${CRUN}" 2>/dev/null || true)"
gate_probe="${TESTDIR:-$(mktemp -d)}/gate-probe.sh"
{
    printf '%s\n' 'set -uo pipefail' 'entrypoint_pin_verdict="$1"; entrypoint_pin_status="$2"; gate_require="$3"' \
        'agent_name=acme; session_exec_path=/fixture/acme; AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD=""' \
        'audit() { :; }; refuse() { [[ "$1" == MSG-* ]] && printf "%s\n" "$1"; exit 1; }' \
        'ai_tools_entrypoint_verify__is_required() { [[ "${gate_require}" == yes ]]; }' \
        'ai_tools_entrypoint_verify__find_package_dir() { return 1; }' \
        'ai_tools_entrypoint_verify__read_pin_kind() { printf verified; }' \
        'ai_tools_entrypoint_verify__read_stale_field() { return 1; }' \
        'ai_tools_entrypoint_verify__get_pin_path() { printf /fixture/pin; }' \
        'ai_tools_providers__read_agent_manifest_field() { [[ "$1" == acme && "$2" == npm_package ]] && printf @acme/agent; return 0; }'
    printf '%s\n' "${gate_text}"
    printf '%s\n' 'printf "started\n"'
} > "${gate_probe}"
# gate_answer <verdict> <status> <require> : what the probe printed, on one line. The probe exits 1 on a refusal,
#   which under this file's pipefail is the pipeline's status, so the capture does not end the file.
gate_answer() { bash "${gate_probe}" "$1" "$2" "$3" 2>&1 | tr '\n' ' ' || true; }
if [[ "$(grep -c '^esac$' <<<"${gate_text}")" != 2 ]]; then
    fail "the installed shim's pin gate does not hold the status check followed by the pin case"
else
    gate_faults=()
    while IFS='|' read -r gate_verdict gate_status gate_require gate_want; do
        [[ -n "${gate_verdict}" ]] || continue
        gate_got="$(gate_answer "${gate_verdict}" "${gate_status}" "${gate_require}")"
        [[ "${gate_got}" == "${gate_want} " ]] \
            || gate_faults+=("${gate_verdict}:${gate_status} require ${gate_require} gave '${gate_got}', want '${gate_want}'")
    done <<'GATE'
ok|0|no|started
ok|0|yes|started
unpinned|2|no|started
unpinned|2|yes|MSG-V2K7
mismatch|1|no|MSG-H7S2
unreadable|2|no|MSG-G5R6
pin-unreadable|2|no|MSG-X8E4
unchecked|2|no|MSG-U9Q8
ok|1|no|MSG-U9Q8
unpinned|0|no|MSG-U9Q8
GATE
    if (( ${#gate_faults[@]} == 0 )); then
        pass "the installed shim's pin gate starts a session on ok and unpinned at their statuses alone, and refuses every other verdict under its code"
    else
        fail "the installed shim's pin gate: $(printf '%s; ' "${gate_faults[@]}")"
    fi
    # The same text composes the replacement the refusals that end with it print. The probe's manifest reader answers
    # `acme`'s npm_package, and in the remedy probe the package-directory reader answers a fixture directory
    # for the arguments the shim must pass -- the entrypoint and that package -- and does not print a path for any
    # other, and `refuse` prints every line: `mismatch` and `unreadable` each end with the replacement, the removal run
    # as the sandbox account, and print none of its lines twice, and `unreadable` keeps the relabel ahead of it.
    # A directory holding a space is quoted for a shell. The refusal probe differs in the package-directory reader
    # alone, which declines, as it does for a path that is not one shell word: each refusal keeps its code and ends
    # with the provisioning command alone.
    remedy_probe="${TESTDIR:-$(mktemp -d)}/gate-remedy-probe.sh"
    refusal_probe="${TESTDIR:-$(mktemp -d)}/gate-refusal-probe.sh"
    sed -e 's|^ai_tools_entrypoint_verify__find_package_dir() { return 1; }$|ai_tools_entrypoint_verify__find_package_dir() { [[ "$1" == /fixture/acme \&\& "$2" == @acme/agent ]] \&\& printf /fixture/pkg; }|' \
        -e 's|^audit() { :; }; refuse() .*$|audit() { :; }; refuse() { printf "%s\\n" "$@"; exit 1; }|' \
        "${gate_probe}" > "${remedy_probe}"
    sed -e 's|^audit() { :; }; refuse() .*$|audit() { :; }; refuse() { printf "%s\\n" "$@"; exit 1; }|' \
        "${gate_probe}" > "${refusal_probe}"
    remedy_mismatch="$(bash "${remedy_probe}" mismatch 1 no 2>&1 || true)"
    remedy_unreadable="$(bash "${remedy_probe}" unreadable 2 no 2>&1 || true)"
    expected_replacement="End every running session first -- let each finish, or stop them all:
  atr stop
  sudo -u ${SANDBOX_USER} rm -rf -- /fixture/pkg
  atr admin system bootstrap"
    relabel_line="$(grep -nxF '  atr admin system entrypoints relabel' <<<"${remedy_unreadable}" || true)"
    replacement_line="$(grep -nxF 'End every running session first -- let each finish, or stop them all:' \
        <<<"${remedy_unreadable}" || true)"
    if [[ "$(grep -c '&& printf /fixture/pkg; }$' "${remedy_probe}")" != 1 \
            || "$(grep -c '"$1" == acme && "$2" == npm_package ]] && printf @acme/agent; return 0; }$' "${remedy_probe}")" != 1 \
            || "$(grep -c '"$1" == acme && "$2" == npm_package ]] && printf @acme/agent; return 0; }$' "${refusal_probe}")" != 1 \
            || "$(grep -c 'refuse() { printf' "${remedy_probe}")" != 1 \
            || "$(grep -c 'refuse() { printf' "${refusal_probe}")" != 1 \
            || "$(grep -c '^ai_tools_entrypoint_verify__find_package_dir() { return 1; }$' "${refusal_probe}")" != 1 ]]; then
        fail "setup: the replacement probes do not carry their stubs"
    else
        [[ "${remedy_mismatch}" == MSG-H7S2$'\n'* ]] \
            && check_replacement "mismatch ends with the removal of the package directory as ${SANDBOX_USER}, between atr stop and the provisioning command" \
                "${remedy_mismatch}" "${expected_replacement}" \
            || fail "the mismatch probe did not refuse under MSG-H7S2: $(tr '\n' '|' <<<"${remedy_mismatch}")"
        [[ "${remedy_unreadable}" == MSG-G5R6$'\n'* ]] \
            && check_replacement "unreadable ends with the same replacement" "${remedy_unreadable}" "${expected_replacement}" \
            || fail "the unreadable probe did not refuse under MSG-G5R6: $(tr '\n' '|' <<<"${remedy_unreadable}")"
        [[ -n "${relabel_line}" && -n "${replacement_line}" && "$(grep -c '' <<<"${relabel_line}")" == 1 \
            && "${relabel_line%%:*}" -lt "${replacement_line%%:*}" ]] \
            && pass "unreadable names the relabel once, ahead of the replacement" \
            || fail "the relabel line of unreadable: $(tr '\n' '|' <<<"${remedy_unreadable}")"
        sed -i 's|&& printf /fixture/pkg; }$|\&\& printf "/fixture/a b"; }|' "${remedy_probe}"
        remedy_mismatch="$(bash "${remedy_probe}" mismatch 1 no 2>&1 || true)"
        if grep -qxF "  sudo -u ${SANDBOX_USER} rm -rf -- /fixture/a\\ b" <<<"${remedy_mismatch}"; then
            pass "the removal quotes the directory for a shell, so a space does not split it into two paths"
        else
            fail "the removal of a directory holding a space: $(tr '\n' '|' <<<"${remedy_mismatch}")"
        fi
        refusal_mismatch="$(bash "${refusal_probe}" mismatch 1 no 2>&1 || true)"
        refusal_unreadable="$(bash "${refusal_probe}" unreadable 2 no 2>&1 || true)"
        [[ "${refusal_mismatch}" == MSG-H7S2$'\n'* ]] \
            && check_replacement "with the package directory not composed, mismatch ends with the provisioning command alone" \
                "${refusal_mismatch}" "  atr admin system bootstrap" \
            || fail "the mismatch refusal probe did not refuse under MSG-H7S2: $(tr '\n' '|' <<<"${refusal_mismatch}")"
        [[ "${refusal_unreadable}" == MSG-G5R6$'\n'* ]] \
            && check_replacement "with the package directory not composed, unreadable ends with the provisioning command alone" \
                "${refusal_unreadable}" "  atr admin system bootstrap" \
            || fail "the unreadable refusal probe did not refuse under MSG-G5R6: $(tr '\n' '|' <<<"${refusal_unreadable}")"
    fi
fi

section "ai-tools-run: the verified entrypoint is the one exec'd"

# The shim checks the RESOLVED entrypoint (label preflight, and the identity re-check) and must hand systemd that same
# path. Naming the launcher symlink in ExecStart instead would leave the manager re-resolving it after every check has
# run, so a repoint in that window would go unobserved on a DAC-only host. Asserted against the deployed script,
# the same way the unit properties are.
if grep -qE -- '-- "\$\{session_exec_path\}" "\$@"' "${CRUN}"; then
    pass "ai-tools-run execs the resolved entrypoint, not the launcher symlink"
else
    fail "ai-tools-run does not ExecStart \${session_exec_path} -- the file checked is not the file exec'd"
fi

# The re-check must sit AFTER the session-env fragments, not with the earlier validation -- its whole value is the width
# of the window it leaves (launch.rule.md). Asserted by line order, because no behaviour of the code reveals where it
# runs. The distance counts CODE lines only: a comment or a blank between the two runs nothing, so it does not widen
# the window, and the launch invocation carries a comment block of its own that would otherwise trip this.
crun_recheck_line="$(grep -n 'entrypoint_identity' "${CRUN}" | tail -n1 | cut -d: -f1 || true)"
crun_launch_line="$(grep -m1 -n '^systemd-run --user --pty --quiet' "${CRUN}" | cut -d: -f1 || true)"
if [[ -z "${crun_recheck_line}" || -z "${crun_launch_line}" ]]; then
    fail "ai-tools-run has no last-moment entrypoint re-check before systemd-run"
elif (( crun_recheck_line >= crun_launch_line )); then
    fail "the entrypoint re-check follows systemd-run (re-check line ${crun_recheck_line}, launch line ${crun_launch_line}) -- it observes nothing"
else
    crun_lines_between="$(sed -n "$(( crun_recheck_line + 1 )),$(( crun_launch_line - 1 ))p" "${CRUN}" \
        | grep -cvE '^[[:space:]]*(#|$)' || true)"
    if (( crun_lines_between < 20 )); then
        pass "ai-tools-run re-checks the entrypoint identity immediately before the launch"
    else
        fail "the entrypoint re-check is not immediately before systemd-run (${crun_lines_between} code lines between line ${crun_recheck_line} and line ${crun_launch_line}) -- the window it narrows is back"
    fi
fi

# The launch-time cache cleanup walks a tree for up to its bound, so it runs ahead of the re-check, where it widens
# no window, and only for a session launch: a print-and-exit run does not load the library. Read as source like
# the re-check, since a launch that reaches the step starts a session.
# shellcheck disable=SC2016  # grep patterns over the shim's own text
crun_cleanup_line="$(grep -m1 -n 'ai_tools_cache_cleanup__remove_due_groups "' "${CRUN}" | cut -d: -f1 || true)"
crun_cleanup_gate_line="$(grep -n '^if (( show_banner )); then$' "${CRUN}" | tail -n1 | cut -d: -f1 || true)"
if [[ -z "${crun_cleanup_line}" || -z "${crun_recheck_line}" || -z "${crun_cleanup_gate_line}" ]]; then
    fail "ai-tools-run's cache cleanup step, its session-launch gate or the re-check is no longer where this reads it (cleanup '${crun_cleanup_line}', gate '${crun_cleanup_gate_line}', re-check '${crun_recheck_line}')"
elif (( crun_cleanup_gate_line < crun_cleanup_line && crun_cleanup_line < crun_recheck_line )); then
    pass "ai-tools-run cleans the launch caches for a session launch alone, ahead of the last-moment re-check"
else
    fail "the cache cleanup step (line ${crun_cleanup_line}) is not inside the session-launch gate (line ${crun_cleanup_gate_line}) ahead of the re-check (line ${crun_recheck_line})"
fi

# The `entrypoint:` audit line names an override only where the caller set AI_TOOLS_ENTRYPOINT_PIN_DIR, which holds
# while the shim reads the variable before entrypoint-verify.lib.sh assigns its default. Driving a launch would leave
# the line in the host's journal, so the shim's own capture lines, the library's default line and the audit line are
# read out of the installed files and run in a shell of their own with `audit` printing its message: unset, empty
# and set, in the shim's order. The control runs the same lines with the capture after the default, the order a moved
# capture would take, and must read an unset variable as an override. The order in the shim is read as source,
# for the line that clears the field and for the line that reads the variable, each ahead of the library's first source.
# shellcheck disable=SC2016  # grep patterns over the shim's and the library's own text
crun_capture="$(grep -E '^AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD=""$|^\[\[ -z "\$\{AI_TOOLS_ENTRYPOINT_PIN_DIR:-\}" \]\] \|\| AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD=' "${CRUN}" || true)"
crun_capture_line="$(grep -m1 -n '^AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD=""$' "${CRUN}" | cut -d: -f1 || true)"
# shellcheck disable=SC2016
crun_capture_read_line="$(grep -m1 -n '^\[\[ -z "\${AI_TOOLS_ENTRYPOINT_PIN_DIR:-}" \]\] || AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD=' "${CRUN}" | cut -d: -f1 || true)"
# shellcheck disable=SC2016
crun_verify_source_line="$(grep -m1 -nE '^[^#]*source "\$\{AI_TOOLS_RUN__LIB_DIR\}/entrypoint-verify\.lib\.sh"' "${CRUN}" | cut -d: -f1 || true)"
crun_audit="$(grep -E '^audit info "entrypoint: ' "${CRUN}" || true)"
# shellcheck disable=SC2016
crun_pin_default="$(grep -E '^: "\$\{AI_TOOLS_ENTRYPOINT_PIN_DIR:=' /usr/local/lib/ai-tools/entrypoint-verify.lib.sh 2>/dev/null || true)"
if [[ "$(wc -l <<< "${crun_capture}")" != 2 || -z "${crun_capture_line}" || -z "${crun_capture_read_line}" \
        || -z "${crun_verify_source_line}" \
        || "$(wc -l <<< "${crun_audit}")" != 1 || -z "${crun_audit}" || -z "${crun_pin_default}" ]]; then
    crun_missing=()
    [[ "$(wc -l <<< "${crun_capture}")" == 2 && -n "${crun_capture_line}" ]] \
        || crun_missing+=("the two AI_TOOLS_RUN__ENTRYPOINT_PIN_DIR_FIELD capture lines in ${CRUN}")
    [[ -n "${crun_capture_read_line}" ]] || crun_missing+=("the line in ${CRUN} that reads AI_TOOLS_ENTRYPOINT_PIN_DIR")
    [[ -n "${crun_verify_source_line}" ]] || crun_missing+=("the source of entrypoint-verify.lib.sh in ${CRUN}")
    [[ "$(wc -l <<< "${crun_audit}")" == 1 && -n "${crun_audit}" ]] || crun_missing+=("one entrypoint audit line in ${CRUN}")
    [[ -n "${crun_pin_default}" ]] || crun_missing+=("the pin directory default in the installed entrypoint-verify.lib.sh")
    fail "the audit line's override field is not read, missing: $(IFS=';'; printf '%s' "${crun_missing[*]}" | sed 's/;/; /g') -- an installed shim older than this checkout reads this way until a reinstall"
else
    # The libraries the shim sources ahead of the read, named by its own source lines, must not load the verifier
    # themselves, or its default would be assigned before the line this row reads.
    crun_early_libs=()
    while IFS=: read -r crun_lib_line crun_lib_text; do
        [[ "${crun_lib_text}" =~ source\ \"\$\{AI_TOOLS_RUN__LIB_DIR\}/([a-z0-9-]+\.lib\.sh)\" ]] || continue
        (( crun_lib_line < crun_capture_read_line )) && crun_early_libs+=("/usr/local/lib/ai-tools/${BASH_REMATCH[1]}")
    done < <(grep -nE '^[^#]*source "\$\{AI_TOOLS_RUN__LIB_DIR\}/' "${CRUN}" || true)
    # grep exits 1 where no library matches and above 1 where it could not read one, which is not a reading that none
    # loads the verifier. With no library named it would read this file's stdin, so the empty list is decided first.
    crun_verifier_loading_libraries="" crun_library_search_status=0
    if (( ${#crun_early_libs[@]} > 0 )); then
        crun_verifier_loading_libraries="$(grep -lE '^[^#]*source[^#]*entrypoint-verify\.lib\.sh' -- "${crun_early_libs[@]}" 2>/dev/null < /dev/null)" \
            || crun_library_search_status=$?
    fi
    if (( ${#crun_early_libs[@]} == 0 )); then
        fail "the libraries ai-tools-run sources ahead of the override read were not found where this reads them"
    elif (( crun_library_search_status > 1 )); then
        fail "a library ai-tools-run sources ahead of the override read could not be read (grep exit ${crun_library_search_status}), so whether one loads entrypoint-verify.lib.sh is not known: ${crun_early_libs[*]}"
    elif [[ -n "${crun_verifier_loading_libraries}" ]]; then
        fail "a library ai-tools-run sources ahead of the override read names entrypoint-verify.lib.sh: ${crun_verifier_loading_libraries//$'\n'/ }"
    else
        pass "none of the ${#crun_early_libs[@]} libraries ai-tools-run sources ahead of the override read loads entrypoint-verify.lib.sh"
    fi
    if (( crun_capture_line < crun_capture_read_line && crun_capture_read_line < crun_verify_source_line )); then
        pass "ai-tools-run reads whether the caller set AI_TOOLS_ENTRYPOINT_PIN_DIR after clearing the field and before the first source of entrypoint-verify.lib.sh"
    else
        fail "ai-tools-run clears the override field at line ${crun_capture_line} and reads AI_TOOLS_ENTRYPOINT_PIN_DIR at line ${crun_capture_read_line}, which must both precede its first source of entrypoint-verify.lib.sh (line ${crun_verify_source_line}), in that order"
    fi
    # audit_field_line <first> <second> <env>...: the audit message the lines print in <first>, <second> order.
    audit_field_line() {
        local first="$1" second="$2"; shift 2
        env -i PATH=/usr/bin:/bin "$@" /usr/bin/bash -c 'set -euo pipefail
            audit() { printf "%s\n" "$2"; }
            agent_name=acme entrypoint_pin_verdict=ok require_entrypoint_verify=no
            eval "$1"; eval "$2"; eval "$3"' _ "${first}" "${second}" "${crun_audit}" 2>&1 || true
    }
    crun_want='entrypoint: agent=acme pin=ok require=no'
    crun_unset="$(audit_field_line "${crun_capture}" "${crun_pin_default}")"
    crun_empty="$(audit_field_line "${crun_capture}" "${crun_pin_default}" AI_TOOLS_ENTRYPOINT_PIN_DIR=)"
    crun_set="$(audit_field_line "${crun_capture}" "${crun_pin_default}" AI_TOOLS_ENTRYPOINT_PIN_DIR=/nonexistent/pins)"
    crun_moved="$(audit_field_line "${crun_pin_default}" "${crun_capture}")"
    if [[ "${crun_moved}" != "${crun_want} pin_dir=override" ]]; then
        fail "control: the capture run after the library's default did not read an unset variable as an override ('${crun_moved}'), so the rows show nothing"
    else
        pass "control: the capture run after the library's default reads an unset variable as an override"
        if [[ "${crun_unset}" == "${crun_want}" && "${crun_empty}" == "${crun_want}" ]]; then
            pass "the entrypoint audit line carries no pin_dir field with AI_TOOLS_ENTRYPOINT_PIN_DIR unset or empty"
        else
            fail "the entrypoint audit line with AI_TOOLS_ENTRYPOINT_PIN_DIR unset read '${crun_unset}', empty '${crun_empty}'"
        fi
        if [[ "${crun_set}" == "${crun_want} pin_dir=override" ]]; then
            pass "the entrypoint audit line carries pin_dir=override, and not the path, where the caller set AI_TOOLS_ENTRYPOINT_PIN_DIR"
        else
            fail "the entrypoint audit line with AI_TOOLS_ENTRYPOINT_PIN_DIR set read '${crun_set}'"
        fi
    fi
fi

# The live listing the cleaner reads, as the sandbox account with its runtime directory named as the shim names it:
# where the manager answers, it answers with a count, and a glob no unit matches counts none. Which states count is
# the unit file's table over fixture rows; a unit started to be listed is what no automated file makes.
#
# Where the account's own bus refuses a process root switched into it -- the refusal integration/systemd.sh
# and install.sh reach the manager around with the machine transport, which the shim cannot use, since it runs
# as the account -- both readings are `unknown`. That is the shipped limitation: every launch then skips
# the launch-timed caches, a removal does not happen, and the Caches section shows them overdue for information
# (updater.rule.md). It is recorded with `note` and the manager's error, not failed. Any other reading -- one unknown
# beside a count, a count for the unmatched glob, an empty reading -- is a reader that disagrees with itself, and fails.
crun_sandbox_uid="$(id -u "${SANDBOX_USER}" 2>/dev/null || true)"
if [[ ! -r /usr/local/lib/ai-tools/cache-cleanup.lib.sh ]]; then
    skip "the live session listing" "cache-cleanup.lib.sh is not installed"
elif [[ -z "${crun_sandbox_uid}" || ! -S "/run/user/${crun_sandbox_uid}/bus" ]]; then
    skip "the live session listing" "the sandbox account's user manager is not up (no bus at /run/user/${crun_sandbox_uid:-?}/bus)"
else
    # shellcheck disable=SC2016  # the inner shell expands these, not this one
    crun_listing="$(as_sandbox bash -c 'export XDG_RUNTIME_DIR="/run/user/$1"
        source /usr/local/lib/ai-tools/cache-cleanup.lib.sh || exit 99
        printf "%s %s" "$(ai_tools_cache_cleanup__read_active_session_count "$2")" \
            "$(ai_tools_cache_cleanup__read_active_session_count "$3")"' \
        _ "${crun_sandbox_uid}" "${SANDBOX_USER}-*-*.service" 'ai-tools-test-no-such-unit-*.service' 2>/dev/null || true)"
    if [[ "${crun_listing}" =~ ^[0-9]+\ 0$ ]]; then
        pass "the sandbox account's manager answers the session listing with a count (${crun_listing%% *} session unit(s)), and a glob no unit matches counts none"
    elif [[ "${crun_listing}" == "unknown unknown" ]]; then
        # The library discards the manager's stderr, so the same listing is asked again here to name the refusal.
        # shellcheck disable=SC2016  # the inner shell expands these, not this one
        crun_listing_error="$(as_sandbox bash -c 'export XDG_RUNTIME_DIR="/run/user/$1"
            /usr/bin/timeout 5 /usr/bin/systemctl --user list-units --type=service --all --plain --no-legend >/dev/null
            printf " (exit %s)" "$?"' _ "${crun_sandbox_uid}" 2>&1 || true)"
        crun_listing_error="${crun_listing_error//$'\n'/ }"
        note "the sandbox account's bus refuses the session listing, so no launch cleans the launch-timed caches on this host -- the shipped limitation" \
            "systemctl --user as the account: ${crun_listing_error:0:300}"
    else
        fail "the live session listing read neither a count and a zero nor a refusal: '${crun_listing}'"
    fi
fi

section "ai-tools-run: every launch writes its launch line"

# The `launch:` line is the journal's record of a session, so it is written outside the conditional probes: a launch
# that read no SELinux mode with the requirement off -- a declared DAC-only container without getenforce -- writes it
# too. Driving a launch would leave the line in the host's journal, so the shim's own lines are read
# out of the installed file and run in a shell of their own with `audit` printing its message: the top-level
# initialisations, then the line, as that state leaves them. The label reads run before the line with matchpathcon
# and stat as shell functions: the control is a read that completes and prints each type, then one that completes
# without a type prints `none`, and one that fails prints `unread`.
# shellcheck disable=SC2016  # grep patterns over the shim's own text
crun_launch_inits="$(grep -E '^(expected_entrypoint_type|domain_permissive|exec_label_log_field)=' "${CRUN}" || true)"
crun_launch_audit="$(grep -E '^audit info "launch: ' "${CRUN}" || true)"
# shellcheck disable=SC2016
crun_label_read="$(awk '/^        if (expected|actual)_entrypoint_context="\$\(/ { inside = 1 } inside { print } inside && /^        fi$/ { inside = 0 }' "${CRUN}")"
if [[ "$(wc -l <<< "${crun_launch_inits}")" != 3 || "$(wc -l <<< "${crun_launch_audit}")" != 1 \
        || -z "${crun_launch_audit}" || "$(grep -c '^        fi$' <<< "${crun_label_read}")" != 2 ]]; then
    fail "the launch line is not written at the shim's top level, or its initialisations or the two label reads are not where this reads them (inits '${crun_launch_inits//$'\n'/; }', line '${crun_launch_audit:0:60}', label reads '${crun_label_read//$'\n'/; }') -- an installed shim older than this checkout reads this way until a reinstall"
else
    # launch_line <reads> : the message the launch line prints after the initialisations and <reads>.
    launch_line() {
        env -i PATH=/usr/bin:/bin /usr/bin/bash -c 'set -euo pipefail
            audit() { printf "%s\n" "$2"; }
            agent_name=acme selinux_mode="" require_selinux=no entrypoint_path=/opt/ai-tools/acme
            eval "$1"; eval "$2"; eval "$3"' _ "${crun_launch_inits}" "$1" "${crun_launch_audit}" 2>&1 || true
    }
    # label_reads <matchpathcon body> <stat body> : the two reads, after the stubs.
    label_reads() { printf 'matchpathcon() { %s; }; stat() { %s; }\n%s\n' "$1" "$2" "${crun_label_read}"; }
    crun_read_line="$(launch_line "$(label_reads 'printf "system_u:object_r:usr_t:s0\n"' \
        'printf "system_u:object_r:ai_tools_exec_t:s0\n"')")"
    if [[ "${crun_read_line}" != *' exec_label=ai_tools_exec_t expected=usr_t '* ]]; then
        fail "control: the launch line after reads that complete did not print each type read ('${crun_read_line}'), so the rows show nothing"
    else
        pass "control: the launch line after reads that complete prints each type read"
        crun_typeless_line="$(launch_line "$(label_reads 'printf "<<none>>\n"' 'printf "?\n"')")"
        crun_failed_line="$(launch_line "$(label_reads 'return 1' 'return 1')")"
        crun_unread_line="$(launch_line :)"
        if [[ "${crun_typeless_line}" == *' exec_label=none expected=none '* ]]; then
            pass "a label read that completes without a type prints none"
        else
            fail "a label read that completed without a type printed '${crun_typeless_line}'"
        fi
        if [[ "${crun_failed_line}" == *' exec_label=unread expected=unread '* ]]; then
            pass "a label read that fails prints unread, not none"
        else
            fail "a label read that failed printed '${crun_failed_line}'"
        fi
        if [[ "${crun_unread_line}" == 'launch: agent=acme selinux=unknown '*' exec_label=unread expected=unread '*' require=no '* ]]; then
            pass "a launch that read no SELinux mode with the requirement off writes one launch line, its labels marked unread"
        else
            fail "the launch line in the state the probes skip read '${crun_unread_line}'"
        fi
    fi
fi

section "ai-tools-run: a confined launch names the session's SELinux context"

# Read as source: a launch that reached systemd-run would start a session. The property array is on the systemd-run
# call, built in one place from the verdict's own predicate, with no `-` prefix, so a context systemd cannot set fails
# the unit; the verdict's session-context token has an arm refusing under its code; the manager is read
# from user@<uid>.service's MainPID and no longer through pgrep.
# shellcheck disable=SC2016  # grep patterns over the shim's own text
crun_launch_call="$(awk '/^systemd-run --user --pty --quiet/ { inside = 1 } inside { print } inside && /-- "\$\{session_exec_path\}"/ { exit }' "${CRUN}")"
if grep -qF '"${session_context_property[@]}"' <<< "${crun_launch_call}"; then
    pass "the systemd-run call carries the session-context property array"
else
    fail "the systemd-run call does not carry \"\${session_context_property[@]}\""
fi
# shellcheck disable=SC2016
crun_property_lines="$(grep -cE '^[[:space:]]*session_context_property=\( "--property=SELinuxContext=\$\{session_context\}" \)$' "${CRUN}" || true)"
# shellcheck disable=SC2016
crun_property_gate="$(grep -B1 -E '^[[:space:]]*session_context_property=\( "--property=' "${CRUN}" || true)"
crun_property_gate="${crun_property_gate%%$'\n'*}"
# shellcheck disable=SC2016
crun_expected_set="$(grep -A2 -E '^[[:space:]]*if ai_tools_confinement__is_session_context_expected ' "${CRUN}" | grep -cE '^[[:space:]]*session_context_expected=yes$' || true)"
crun_expected_assignments="$(grep -cE '^[[:space:]]*session_context_expected=yes$' "${CRUN}" || true)"
if [[ "${crun_property_lines}" == 1 && "${crun_property_gate}" == *'"${session_context_expected}" == yes'* \
        && "${crun_expected_set}" == 1 && "${crun_expected_assignments}" == 1 ]]; then
    pass "the property is SELinuxContext= without a dash prefix, set where the verdict's predicate holds"
else
    fail "the property assignment (${crun_property_lines}), its gate ('${crun_property_gate}'), the predicate call (${crun_expected_set}) or the one assignment it sets (${crun_expected_assignments}) is not where this reads it"
fi
crun_context_arm="$(awk '/^        session-context\)$/ { inside = 1 } inside { print } inside && /;;$/ { exit }' "${CRUN}")"
if grep -q 'refuse MSG-R4K2 ' <<< "${crun_context_arm}"; then
    pass "the verdict's case refuses session-context under MSG-R4K2"
else
    fail "the verdict's case has no session-context arm refusing under MSG-R4K2"
fi
# shellcheck disable=SC2016
if grep -qE 'systemctl show --property=MainPID --value "user@\$\{UID\}\.service"' "${CRUN}" \
        && ! grep -qE '^[^#]*\bpgrep\b' "${CRUN}"; then
    pass "the shim reads the user manager from user@<uid>.service's MainPID and does not run pgrep"
else
    fail "the shim does not read the manager from user@<uid>.service's MainPID, or still runs pgrep"
fi

# The early-exit warning's lines where the unit named the context, read out of the installed shim and run with the label
# reader stubbed: the 229 line, and after a 203 the relabel only where the label now differs, the label unknown
# where the read fails, and the other causes where it is unchanged. The control runs the block with no property set.
crun_context_block="$(awk '/^    early_exit_context_lines=\(\)$/ { inside = 1 } inside { print } inside && /^    fi$/ { exit }' "${CRUN}")"
if [[ -z "${crun_context_block}" ]]; then
    fail "ai-tools-run's early-exit context lines are not where this reads them -- an installed shim older than this checkout reads this way until a reinstall"
else
    # early_exit_lines <status> <label|unread> <property|none> : the lines the block builds, one per line.
    early_exit_lines() {
        env -i PATH=/usr/bin:/bin /usr/bin/bash -c 'set -euo pipefail
            ai_tools_confinement__read_file_context() { [[ "${fixture_label}" != unread ]] || return 1
                                                       printf "%s\n" "${fixture_label}"; }
            session_exit_status="$1" fixture_label="$2" session_unit_name=ai-tools-acme-1.service
            session_exec_path=/opt/ai-tools/.nvm/versions/node/v1.2.3/bin/acme session_context_log_field=u:r:ai_tools_t:s0
            declare -a session_context_property=()
            [[ "$3" == none ]] || session_context_property=( "--property=SELinuxContext=u:r:ai_tools_t:s0" )
            eval "$4"
            printf "%s\n" "${early_exit_context_lines[@]+"${early_exit_context_lines[@]}"}"' \
            _ "$1" "$2" "$3" "${crun_context_block}" 2>&1 || true
    }
    crun_control="$(early_exit_lines 203 bin_t none)"
    if [[ -n "${crun_control}" ]]; then
        fail "control: with no property set the block still printed lines ('${crun_control}'), so the rows show nothing"
    else
        pass "control: with no property set the early-exit warning gains no context line"
        crun_229="$(early_exit_lines 229 system_u:object_r:ai_tools_exec_t:s0 set)"
        crun_moved="$(early_exit_lines 203 system_u:object_r:bin_t:s0 set)"
        crun_kept="$(early_exit_lines 203 system_u:object_r:ai_tools_exec_t:s0 set)"
        crun_unread="$(early_exit_lines 203 unread set)"
        [[ "${crun_229}" == *"Status 229 may be systemd's for a SELinux context it could not set"* ]] \
            && pass "a 229 names the context systemd may have failed to set" \
            || fail "a 229 printed: ${crun_229}"
        [[ "${crun_moved}" == *"now labelled system_u:object_r:bin_t:s0"* && "${crun_moved}" == *"entrypoints relabel"* ]] \
            && pass "a 203 over a label that now differs names it and the relabel" \
            || fail "a 203 over a changed label printed: ${crun_moved}"
        [[ "${crun_kept}" == *"noexec or nosuid mount"* && "${crun_kept}" != *"entrypoints relabel"* ]] \
            && pass "a 203 over an unchanged label names the other causes and not the relabel" \
            || fail "a 203 over an unchanged label printed: ${crun_kept}"
        [[ "${crun_unread}" == *"could not be read"* && "${crun_unread}" != *"entrypoints relabel"* ]] \
            && pass "a 203 whose label read fails says the label is unknown" \
            || fail "a 203 with an unread label printed: ${crun_unread}"
    fi
fi

# The shim runs this read as the sandbox account, so the account's own systemctl show is what answers, not root's: it
# must name the pid root reads for the same unit, a process of that account whose context the account can read.
crun_manager_uid="$(id -u "${SANDBOX_USER}" 2>/dev/null || true)"
crun_root_pid="$(systemctl show --property=MainPID --value "user@${crun_manager_uid}.service" 2>/dev/null || true)"
if [[ -z "${crun_manager_uid}" || ! "${crun_root_pid}" =~ ^[1-9][0-9]*$ ]]; then
    skip "the sandbox account's read of its user manager" "user@${crun_manager_uid:-?}.service has no main process (linger off, or the manager down)"
else
    crun_account_pid="$(timeout 10 runuser -u "${SANDBOX_USER}" -- \
        systemctl show --property=MainPID --value "user@${crun_manager_uid}.service" < /dev/null 2>&1 || true)"
    # The account opens the file itself: a redirection here would be root's open.
    crun_account_context="$(timeout 10 runuser -u "${SANDBOX_USER}" -- \
        cat "/proc/${crun_root_pid}/attr/current" < /dev/null 2>/dev/null | tr -d '\000' || true)"
    crun_manager_owner="$(stat -c '%u' "/proc/${crun_root_pid}" 2>/dev/null || true)"
    if [[ "${crun_account_pid}" == "${crun_root_pid}" && "${crun_manager_owner}" == "${crun_manager_uid}" \
            && -n "${crun_account_context}" ]]; then
        pass "the sandbox account's systemctl show names its manager (pid ${crun_root_pid}), whose context it reads (${crun_account_context})"
    else
        fail "the sandbox account's read gave pid '${crun_account_pid}' against root's '${crun_root_pid}' (owner uid '${crun_manager_owner}'), context '${crun_account_context}'"
    fi
fi

finish
