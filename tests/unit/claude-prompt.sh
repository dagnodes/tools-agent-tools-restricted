#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/claude-prompt.sh
# Unit test for the custom-system-prompt resolver (claude-prompt.lib.sh), the operator-side logic the claude launch hook
# applies before it execs a session. The guarantee under test is one instance of "the sandbox cannot widen its own
# surface": a prompt file the sandbox account could influence, or a configured prompt that cannot be honoured, must NOT
# be silently passed to Claude Code -- it either leaves the prompt empty (unconfigured) or REFUSES the launch
# (configured-but-invalid), never a fall-back to a prompt the operator did not set. This drives the resolver into each
# bad state and asserts it moves to no-injection or a refusal, never to injecting an untrusted or wrong prompt.
# The agent-side half (the files are not agent-writable) lives in tests/boundary/access.sh.
#
# Hermetic: /tmp fixtures with known content and a root-only AI_TOOLS_PROMPT_BASE_DIR override, no host config read. Run
# as root (needed to create root-owned fixtures the trust predicate accepts).

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly LIB="/usr/local/lib/ai-tools/claude-prompt.lib.sh"
section "claude-prompt: custom system prompt resolution (unit)"

if [[ ! -r "${LIB}" ]]; then
    skip "claude-prompt" "library not readable at ${LIB}"; finish; exit
fi
# shellcheck source=/dev/null
if ! source "${LIB}" || ! declare -F ai_tools_claude_prompt__resolve_args >/dev/null 2>&1; then
    fail "could not source ${LIB} or it does not define the resolver"; finish; exit
fi

mktestdir
base="${TESTDIR}/prompts"
install -d -o root -g root -m 755 "${base}"
conf="${TESTDIR}/operator.conf"
prompt="${base}/claude-system-prompt.md"
export AI_TOOLS_PROMPT_BASE_DIR="${base}"

# _resolve <argv...> : run the resolver, leaving $RET (0/1), $ARGS (space-joined result), and $ERR (captured stderr)
# for assertions. The array is populated in THIS shell (no subshell), so stderr is captured to a file rather than
# via $(...), which would discard the array.
_resolve() {
    RESULT=()
    if ai_tools_claude_prompt__resolve_args RESULT "${conf}" "$@" 2>"${TESTDIR}/err"; then RET=0; else RET=1; fi
    ARGS="${RESULT[*]:-}"
    ERR="$(cat "${TESTDIR}/err" 2>/dev/null || true)"
}
# reset the fixture to a known-good trusted state before each case
_reset() {
    install -d -o root -g root -m 755 "${base}"
    printf 'You are a sandboxed agent.\n' > "${prompt}"; chown root:root "${prompt}"; chmod 644 "${prompt}"
    : > "${conf}"; chown root:root "${conf}"; chmod 644 "${conf}"
}
_cfg() { printf '%s\n' "$@" > "${conf}"; chown root:root "${conf}"; chmod 644 "${conf}"; }

expect() {  # <desc> <want-ret> <want-args-substr-or-empty> [want-err-substr]
    local desc="$1" wret="$2" wargs="$3" werr="${4:-}"
    if [[ "${RET}" != "${wret}" ]]; then fail "${desc}: ret ${RET} != ${wret} (args='${ARGS}' err='${ERR}')"; return; fi
    if [[ -n "${wargs}" && "${ARGS}" != *"${wargs}"* ]]; then fail "${desc}: args '${ARGS}' lacks '${wargs}'"; return; fi
    if [[ -z "${wargs}" && -n "${ARGS}" ]]; then fail "${desc}: expected no args, got '${ARGS}'"; return; fi
    if [[ -n "${werr}" && "${ERR}" != *"${werr}"* ]]; then fail "${desc}: err '${ERR}' lacks '${werr}'"; return; fi
    pass "${desc}"
}

# 1) Not configured: no key -> no injection, launch (return 0, empty).
_reset; _resolve
expect "unconfigured -> no args" 0 ""

# 2) Append (default mode).
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve
expect "append default -> --append-system-prompt-file" 0 "--append-system-prompt-file ${prompt}"

# 3) Replace mode.
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}" "CLAUDE_SYSTEM_PROMPT_MODE=replace"; _resolve
expect "replace -> --system-prompt-file" 0 "--system-prompt-file ${prompt}"

# 4) An empty inert file is valid (the shipped default): append contributes an empty string but still applies.
_reset; : > "${prompt}"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve
expect "empty inert file -> append" 0 "--append-system-prompt-file ${prompt}"

# 5) Unknown mode -> fail closed (configured but invalid).
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}" "CLAUDE_SYSTEM_PROMPT_MODE=frobnicate"; _resolve
expect "unknown mode -> refuse" 1 "" "unknown CLAUDE_SYSTEM_PROMPT_MODE"

# 6) A per-invocation flag suppresses the operator.conf default (deterministic override).
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve --append-system-prompt-file /somewhere/else.md
expect "cli flag overrides conf -> no injection" 0 ""

# 7) Path outside the trusted base -> fail closed (confined session cannot read it).
_reset; outside="${TESTDIR}/outside.md"; printf 'x\n' > "${outside}"; chown root:root "${outside}"
_cfg "CLAUDE_SYSTEM_PROMPT_FILE=${outside}"; _resolve
expect "path outside base -> refuse" 1 "" "not under"

# 8) Missing file -> fail closed.
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${base}/nope.md"; _resolve
expect "missing file -> refuse" 1 ""

# 9) A directory at the path -> fail closed (a prompt is one regular file). The check is a stat, not
#    a read -- see 9b for why the resolver must not open the file.
_reset; rm -f "${prompt}"; install -d -o root -g root -m 755 "${prompt}"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve
expect "directory at the prompt path -> refuse" 1 "" "not a regular file"
rm -rf "${prompt}"

# 9b) Driven AS THE PROJECTS USER, who runs the wrapper: this suite runs as root, and root reads a
#     0640 file, so a resolver that opened the prompt would pass here and refuse every operator on a
#     stock host, where the shipped prompt is 0640 root:SANDBOX_GROUP and the operator is outside
#     that group by design. A non-empty prompt the caller cannot read must still resolve.
if ! command -v runuser >/dev/null 2>&1; then
    skip "unreadable-to-operator prompt" "runuser unavailable"
else
    _reset; chmod 640 "${prompt}"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"
    rc=0
    # shellcheck disable=SC2016  # $1..$3 are the inner shell's positionals, passed after `_`
    out="$(runuser -u "${PROJECTS_USER}" -- bash -c '
        source "$1" || exit 9
        export AI_TOOLS_PROMPT_BASE_DIR="$2"
        OUT=()
        ai_tools_claude_prompt__resolve_args OUT "$3" || exit $?
        printf "%s\n" "${OUT[*]}"' _ "${LIB}" "${base}" "${conf}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 && "${out}" == *"--append-system-prompt-file ${prompt}"* ]]; then
        pass "a prompt the operator cannot read still resolves (the check is a stat, not a read)"
    else
        fail "a 0640 prompt was refused for the operator (rc ${rc}): ${out}"
    fi
    chmod 644 "${prompt}"
fi

# 9c) An operator.conf the reading account cannot read -> refuse under MSG-H2R7: whether a prompt is configured is
#     unknown. Root reads every file, so the resolver runs as the projects user, the account the trust predicate passes
#     the file for and the read refuses; the same file at 0644 is the control.
if ! command -v runuser >/dev/null 2>&1; then
    skip "unreadable operator.conf" "runuser unavailable"
else
    # _resolve_as_user : the resolver as the projects user, leaving $rc and $out (stdout and stderr together).
    _resolve_as_user() {
        rc=0
        # shellcheck disable=SC2016  # $1..$3 are the inner shell's positionals, passed after `_`
        out="$(runuser -u "${PROJECTS_USER}" -- bash -c '
            source "$1" || exit 9
            export AI_TOOLS_PROMPT_BASE_DIR="$2"
            OUT=()
            ai_tools_claude_prompt__resolve_args OUT "$3" || exit $?
            printf "ARGS=%s\n" "${OUT[*]}"' _ "${LIB}" "${base}" "${conf}" 2>&1)" || rc=$?
    }
    _reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; chmod 600 "${conf}"
    if [[ "$(stat -c '%u %a' "${conf}")" != "0 600" ]]; then
        fail "fixture: operator.conf is not root-owned 600 ($(stat -c '%u %a' "${conf}"))"
    else
        _resolve_as_user
        if [[ "${rc}" -eq 1 ]]; then
            assert_msg MSG-H2R7 "${out}" "an operator.conf the account cannot read refuses the prompt"
        else
            fail "an operator.conf the account cannot read did not refuse (rc ${rc}): ${out}"
        fi
    fi
    chmod 644 "${conf}"
    _resolve_as_user
    if [[ "${rc}" -eq 0 && "${out}" == *"ARGS=--append-system-prompt-file ${prompt}"* ]]; then
        pass "control: the same operator.conf at 0644 resolves the prompt for that account"
    else
        fail "control: a readable operator.conf did not resolve (rc ${rc}): ${out}"
    fi
fi

# 10) Flag smuggling via the path value: the value is a single argument to realpath, so it does not name a
#     file and is refused -- it can never split into a second CLI flag.
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt} --dangerous-flag"; _resolve
expect "flag smuggle in value -> refuse, no extra arg" 1 ""

# --- Trust: states a NON-ROOT writer could create must be refused (the surface-widening guard) ---
# 11) A group/other-writable prompt file -> refuse (the sandbox could swap its content).
_reset; chmod 664 "${prompt}"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve
expect "group-writable file -> refuse" 1 ""

# 12) A symlinked prompt file -> refuse outright (a link could redirect the read).
_reset; ln -sf "${prompt}" "${base}/link.md"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${base}/link.md"; _resolve
expect "symlink file -> refuse" 1 ""

# 13) A group/other-writable prompts base -> refuse (a writable dir lets the file be replaced).
_reset; chmod 777 "${base}"; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; _resolve
expect "world-writable base -> refuse" 1 ""
chmod 755 "${base}"

# 13b) Every directory from the base down to the prompt file must be root's alone, not only the base and the file's
#     own directory: a group-writable directory between them refuses naming it, with the same nested file under a 0755
#     chain as the control. Each mode is read back before the run.
_reset; install -d -o root -g root -m 755 "${base}/mid" "${base}/mid/leaf"
nested_prompt="${base}/mid/leaf/nested.md"
printf 'You are a sandboxed agent.\n' > "${nested_prompt}"; chown root:root "${nested_prompt}"; chmod 644 "${nested_prompt}"
_cfg "CLAUDE_SYSTEM_PROMPT_FILE=${nested_prompt}"; _resolve
expect "control: a nested prompt under a 0755 chain resolves" 0 "--append-system-prompt-file ${nested_prompt}"
chmod 775 "${base}/mid"
if [[ "$(stat -c '%u %a' "${base}/mid")" != "0 775" ]]; then
    fail "fixture: ${base}/mid is not root-owned 775 ($(stat -c '%u %a' "${base}/mid"))"
else
    _resolve
    expect "a group-writable directory between the base and the prompt's own directory -> refuse" 1 "" \
        "${base}/mid, on the way from the prompt base ${base} to CLAUDE_SYSTEM_PROMPT_FILE, is not root's alone (owner=0 mode=775"
fi
rm -rf "${base}/mid"

# 13c) The chain is the path as CLAUDE_SYSTEM_PROMPT_FILE writes it, read before canonicalization: an untrusted
#     directory holding a link back into the base, a trusted directory holding that link, and a base reached through
#     a symlink each refuse, naming the component, where realpath alone would resolve to a trusted chain. The same file
#     named directly under the base is the control.
_reset; install -d -o root -g root -m 755 "${base}/safe" "${base}/bad"
printf 'You are a sandboxed agent.\n' > "${base}/safe/nested.md"; chown root:root "${base}/safe/nested.md"
chmod 644 "${base}/safe/nested.md"; ln -s ../safe "${base}/bad/link"
_cfg "CLAUDE_SYSTEM_PROMPT_FILE=${base}/safe/nested.md"; _resolve
expect "control: the file named directly under the base resolves" 0 "--append-system-prompt-file ${base}/safe/nested.md"
chmod 777 "${base}/bad"
if [[ "$(stat -c '%u %a' "${base}/bad")" != "0 777" ]]; then
    fail "fixture: ${base}/bad is not root-owned 777 ($(stat -c '%u %a' "${base}/bad"))"
else
    _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${base}/bad/link/nested.md"; _resolve
    expect "an untrusted directory holding a link back into the base -> refuse, naming it" 1 "" \
        "${base}/bad, on the way from the prompt base ${base} to CLAUDE_SYSTEM_PROMPT_FILE, is not root's alone (owner=0 mode=777"
fi
chmod 755 "${base}/bad"; _resolve
expect "a link inside a trusted directory -> refuse, naming the link" 1 "" \
    "${base}/bad/link, on the way from the prompt base ${base} to CLAUDE_SYSTEM_PROMPT_FILE, is not root's alone (is a symlink)"
rm -rf "${base}/safe" "${base}/bad"
ln -s "${base}" "${TESTDIR}/prompts-link"
if [[ ! -L "${TESTDIR}/prompts-link" ]]; then
    fail "fixture: ${TESTDIR}/prompts-link is not a symlink"
else
    _reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${TESTDIR}/prompts-link/claude-system-prompt.md"
    AI_TOOLS_PROMPT_BASE_DIR="${TESTDIR}/prompts-link" _resolve
    expect "a base reached through a symlink -> refuse, naming the base" 1 "" \
        "${TESTDIR}/prompts-link, on the way from the prompt base ${TESTDIR}/prompts-link to CLAUDE_SYSTEM_PROMPT_FILE, is not root's alone (is a symlink)"
fi
rm -f "${TESTDIR}/prompts-link"

# 14) A group/other-writable operator.conf -> refuse (its pointer is no longer trustworthy).
_reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"; chmod 646 "${conf}"; _resolve
expect "world-writable operator.conf -> refuse" 1 ""

# 15) The sandbox-side half: the fragment reads the configured file as the sandbox account and
#     refuses a launch whose prompt is not plain text. Driven as root here, which reads the file the
#     same way the sandbox account does; what the case pins is the verdict per content.
if ! declare -F ai_tools_claude_prompt__is_content_text >/dev/null 2>&1; then
    fail "the library does not define ai_tools_claude_prompt__is_content_text"
else
    _reset; _cfg "CLAUDE_SYSTEM_PROMPT_FILE=${prompt}"
    if ai_tools_claude_prompt__is_content_text "${conf}" 2>/dev/null; then
        pass "a configured text prompt passes the sandbox-side content check"
    else
        fail "a configured text prompt was refused by the content check"
    fi
    printf '\x00\x01\x02ELF\x00' > "${prompt}"
    if ! err="$(ai_tools_claude_prompt__is_content_text "${conf}" 2>&1)" && [[ "${err}" == *"not a text file"* ]]; then
        pass "a configured binary prompt refuses at the sandbox-side check, naming the reason"
    else
        fail "a binary prompt was not refused by the content check: ${err}"
    fi
    _reset
    if ai_tools_claude_prompt__is_content_text "${conf}" 2>/dev/null; then
        pass "no configured prompt passes the content check (the baseline)"
    else
        fail "an unconfigured host was refused by the content check"
    fi
fi

finish
