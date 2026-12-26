#!/usr/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/bin/ai-tools-launch
# The launch wrapper every agent's command runs. Each agent package ships /usr/local/bin/<launcher> as a symlink to this
# file, and the launcher name it was invoked as ($0) selects the agent. It runs as the invoking operator: it refuses
# while the library directory is not root's alone, loads the launch checks (launch-wrapper.lib.sh) from it, refuses
# when they cannot be loaded, and hands them the name and the arguments; they end by executing the confinement shim
# /opt/ai-tools/bin/ai-tools-run as the sandbox account through sudo, which is where privilege changes. Shipped 0755
# root:root by ai-tools-base. The launch sequence is in launch.rule.md.
#
# The script runs in the operator's own environment, so it takes none of that environment's code. It starts as a root
# helper does (cli.rule.md, ref-section-g7c8 states what the interpreter line keeps out), with a PATH of its own:
# the root-owned system directories, /usr/local's among them, so sudo, id, readlink, stat and logger resolve there.
# ai-tools-run pins the session's own PATH after the drop. The script writes no file, so it leaves the operator's umask
# alone.

set -euo pipefail
IFS=$'\n\t'
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
export PATH

# providers.lib.sh takes the manifest directories and operator.conf from these names, and secret-patterns.lib.sh
# the patterns file, root-only test hooks that sudo's env_reset keeps from every root consumer. This script runs
# in the operator's environment, so it clears them before its first source, and the launcher gate reads the shipped
# manifests and operator.conf, and the secret-patterns gate the operator's own file, whatever the caller set. The unit
# test sources the gate library itself and sets them there.
unset AI_TOOLS_AGENTS_DIR AI_TOOLS_INTEGRATIONS_DIR AI_TOOLS_OPERATOR_CONF AI_TOOLS_SECRET_PATTERNS_FILE

readonly _AI_TOOLS_LAUNCH__LIB_DIR="/usr/local/lib/ai-tools"
readonly LAUNCH_LIB="${_AI_TOOLS_LAUNCH__LIB_DIR}/launch-wrapper.lib.sh"

# refuse_early <code> <line>... -- the refusal for a state reached before any library is loaded: the library directory
# is not root's alone, or the gate library will not load. The code on its own line, then the message, the shape
# msg.lib.sh's plain mode takes. It names this program rather than the launcher it was invoked as, since the name is
# validated by the library that did not load.
refuse_early() {
    printf '%s\n' "$1" >&2
    printf 'ai-tools-launch: %s\n' "$2" >&2
    printf '%s\n' "${@:3}" >&2
    exit 1
}

# _ai_tools_launch__require_trusted_lib_dir -- refuse unless the library directory is root-owned, not a symlink,
# and writable by neither group nor other: the test ai_tools_conf__is_trusted makes, written out here because
# conf.lib.sh is one of the files the directory holds. A non-root writer of the directory could replace any library this
# script and the gate library source, and every gate would then run that writer's code as the operator. ai-tools-run
# makes the same check as the sandbox account. The refusal states what was read, as ai_tools_conf__read_untrusted_reason
# does.
_ai_tools_launch__require_trusted_lib_dir() {
    local metadata="" owner mode reason
    if [[ -L "${_AI_TOOLS_LAUNCH__LIB_DIR}" ]]; then
        reason="is a symlink"
    elif ! metadata="$(stat -c '%u %a' -- "${_AI_TOOLS_LAUNCH__LIB_DIR}" 2>/dev/null)"; then
        reason="could not be stat-ed"
    else
        owner="${metadata%% *}"; mode="${metadata##* }"
        if [[ "${owner}" == 0 && "${mode}" =~ ^[0-7]+$ ]] && (( (0${mode} & 022) == 0 )); then
            return 0
        fi
        reason="owner=${owner} mode=${mode}, expected owner=0 with no group/other write"
    fi
    command -v logger >/dev/null 2>&1 \
        && logger -t ai-tools-launch -p user.err \
            "library directory ${_AI_TOOLS_LAUNCH__LIB_DIR} ${reason} for $(id -un 2>/dev/null) -- launch refused (fail closed)"
    refuse_early MSG-T9H5 "the launch library directory is not root's alone -- refusing to start" \
        "       ${_AI_TOOLS_LAUNCH__LIB_DIR} ${reason}" \
        "       an administrator restores the installed layout with:" \
        "         atr admin system layout reconcile"
}
_ai_tools_launch__require_trusted_lib_dir

# Load the launch gates and FAIL CLOSED if they are unreachable: the library carries every gate and the exec,
# and a launch that ran on without it would start with every gate off. The functions verified are the ones this file
# calls. Logs to journald through logger, since the library that carries the logger may share the broken directory.
# shellcheck source=SCRIPTDIR/../lib/ai-tools/launch-wrapper.lib.sh
if ! source "${LAUNCH_LIB}" 2>/dev/null \
        || ! declare -F ai_tools_launch_wrapper__init       >/dev/null 2>&1 \
        || ! declare -F ai_tools_launch_wrapper__run_gates      >/dev/null 2>&1 \
        || ! declare -F ai_tools_launch_wrapper__append_agent_args >/dev/null 2>&1 \
        || ! declare -F ai_tools_launch_wrapper__launch_session    >/dev/null 2>&1; then
    command -v logger >/dev/null 2>&1 \
        && logger -t ai-tools-launch -p user.err \
            "required library ${LAUNCH_LIB} unavailable for $(id -un 2>/dev/null) -- launch refused (fail closed)"
    refuse_early MSG-R3Q4 "cannot load the launch gate library -- refusing to start" \
        "       ${LAUNCH_LIB}" \
        "       the install is incomplete or /usr/local/lib/ai-tools is not traversable;" \
        "       reinstall ai-tools, then retry"
fi

# The name this program was invoked as is the launcher; the library accepts it and matches it to an enabled agent.
ai_tools_launch_wrapper__init "${0##*/}"
ai_tools_launch_wrapper__run_gates "$@"

# The agent's own launch arguments precede the operator's, so a standing input from operator.conf (claude's custom
# system prompt) sits before what was typed for this invocation. The ${arr[@]+"..."} form expands to no word at all
# when the array is empty, which is safe under `set -u`.
declare -a agent_args=()
ai_tools_launch_wrapper__append_agent_args agent_args "$@"
ai_tools_launch_wrapper__launch_session ${agent_args[@]+"${agent_args[@]}"} "$@"
