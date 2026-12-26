#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/claude-endpoint.sh
# Unit test for the custom-endpoint resolver (claude-endpoint.lib.sh), the sandbox-side logic the
# claude-code session-env fragment applies to route a session at a non-default ANTHROPIC_BASE_URL.
# What it pins:
#   * only valid, present options are injected; a configured-but-invalid option (malformed URL,
#     model with whitespace, token with control bytes, options with no base URL, a missing/untrusted
#     file, an untrusted operator.conf holding the pointer, an operator.conf or an endpoint file the account
#     cannot read) REFUSES the launch (return 1), never a partial or wrong endpoint;
#   * only the four recognised keys are read -- an arbitrary key in the file never becomes session
#     environment;
#   * the auth token is imported BY NAME (`--setenv=ANTHROPIC_AUTH_TOKEN`, value not on the command
#     line) and exported for that name-only import, and a non-local endpoint with no token warns but
#     still applies while a localhost one does not.
# The agent-side half (the endpoint file is not agent-writable) lives in tests/boundary/access.sh.
#
# Hermetic: /tmp fixtures with a root-only AI_TOOLS_ENDPOINT_BASE_DIR override. Run as root (needed to create root-owned
# fixtures the trust predicate accepts).

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly LIB="/usr/local/lib/ai-tools/claude-endpoint.lib.sh"
section "claude-endpoint: custom API endpoint resolution (unit)"

if [[ ! -r "${LIB}" ]]; then
    skip "claude-endpoint" "library not readable at ${LIB}"; finish; exit
fi
# shellcheck source=/dev/null
if ! source "${LIB}" || ! declare -F ai_tools_claude_endpoint__resolve_setenv_args >/dev/null 2>&1; then
    fail "could not source ${LIB} or it does not define the resolver"; finish; exit
fi

mktestdir
base="${TESTDIR}/endpoints"
install -d -o root -g root -m 755 "${base}"
conf="${TESTDIR}/operator.conf"
epfile="${base}/custom-claude-endpoint.conf"
export AI_TOOLS_ENDPOINT_BASE_DIR="${base}"

_resolve() {
    RESULT=()
    unset ANTHROPIC_AUTH_TOKEN
    if ai_tools_claude_endpoint__resolve_setenv_args RESULT "${conf}" 2>"${TESTDIR}/err"; then RET=0; else RET=1; fi
    ARGS="${RESULT[*]:-}"
    ERR="$(cat "${TESTDIR}/err" 2>/dev/null || true)"
    TOKEN_EXPORTED="${ANTHROPIC_AUTH_TOKEN:-<unset>}"
}
_ep() { printf '%s\n' "$@" > "${epfile}"; chown root:root "${epfile}"; chmod 640 "${epfile}"; }
_reset() {
    install -d -o root -g root -m 755 "${base}"
    _ep '#ANTHROPIC_BASE_URL=x'                                   # inert by default
    printf 'CLAUDE_BASE_URL_FILE=%s\n' "${epfile}" > "${conf}"; chown root:root "${conf}"; chmod 644 "${conf}"
}

expect() {  # <desc> <want-ret> <want-args-substr-or-empty> [want-err-substr]
    local desc="$1" wret="$2" wargs="$3" werr="${4:-}"
    if [[ "${RET}" != "${wret}" ]]; then fail "${desc}: ret ${RET} != ${wret} (args='${ARGS}' err='${ERR}')"; return; fi
    if [[ -n "${wargs}" && "${ARGS}" != *"${wargs}"* ]]; then fail "${desc}: args '${ARGS}' lacks '${wargs}'"; return; fi
    if [[ -z "${wargs}" && -n "${ARGS}" ]]; then fail "${desc}: expected no args, got '${ARGS}'"; return; fi
    if [[ -n "${werr}" && "${ERR}" != *"${werr}"* ]]; then fail "${desc}: err '${ERR}' lacks '${werr}'"; return; fi
    pass "${desc}"
}

# 1) Not configured: pointer absent -> default endpoint, no injection.
_reset; : > "${conf}"; _resolve
expect "unconfigured -> no args" 0 ""

# 2) Inert endpoint file (no option uncommented) -> no injection, launch.
_reset; _resolve
expect "inert file -> no args" 0 ""

# 3) Full valid config -> base URL + models injected, token imported BY NAME and exported.
_reset; _ep \
    'ANTHROPIC_BASE_URL=https://chat.example.tld' \
    'ANTHROPIC_AUTH_TOKEN=sk-secret-123' \
    'ANTHROPIC_MODEL=claude-sonnet-4-5-20250929' \
    'ANTHROPIC_DEFAULT_HAIKU_MODEL=claude-haiku-4-5-20251001'
_resolve
expect "full config -> base url injected" 0 "--setenv=ANTHROPIC_BASE_URL=https://chat.example.tld"
if [[ "${ARGS}" == *"--setenv=ANTHROPIC_MODEL=claude-sonnet-4-5-20250929"* ]]; then
    pass "model injected"; else fail "model not injected: ${ARGS}"; fi
if [[ "${ARGS}" == *"--setenv=ANTHROPIC_DEFAULT_HAIKU_MODEL=claude-haiku-4-5-20251001"* ]]; then
    pass "haiku model injected"; else fail "haiku not injected: ${ARGS}"; fi
# The token appears as a NAME-ONLY setenv (no value on the command line) and is exported.
if [[ "${ARGS}" == *"--setenv=ANTHROPIC_AUTH_TOKEN"* && "${ARGS}" != *"ANTHROPIC_AUTH_TOKEN=sk-secret-123"* ]]; then
    pass "token imported by name, value off command line"; else fail "token value leaked onto args: ${ARGS}"; fi
if [[ "${TOKEN_EXPORTED}" == "sk-secret-123" ]]; then
    pass "token exported for name-only import"; else fail "token not exported: ${TOKEN_EXPORTED}"; fi

# 4) localhost with no token -> injected, no warning, no token.
_reset; _ep 'ANTHROPIC_BASE_URL=http://localhost:11434'; _resolve
expect "localhost no token -> injected" 0 "--setenv=ANTHROPIC_BASE_URL=http://localhost:11434"
if [[ "${ERR}" != *"may reject"* ]]; then
    pass "localhost no-token warning suppressed"; else fail "warned for localhost: ${ERR}"; fi

# 5) Remote with no token -> injected but warned.
_reset; _ep 'ANTHROPIC_BASE_URL=https://chat.example.tld'; _resolve
expect "remote no token -> injected + warn" 0 "--setenv=ANTHROPIC_BASE_URL=https://chat.example.tld" "may reject requests"

# 6) Only the four recognised keys are read; an arbitrary key is ignored.
_reset; _ep 'ANTHROPIC_BASE_URL=http://localhost:8080' 'EVIL_INJECT=whatever' 'PATH=/tmp/evil'; _resolve
expect "unknown keys ignored -> only base url" 0 "--setenv=ANTHROPIC_BASE_URL=http://localhost:8080"
if [[ "${ARGS}" != *"EVIL_INJECT"* && "${ARGS}" != *"/tmp/evil"* ]]; then
    pass "arbitrary keys not injected"; else fail "arbitrary key injected: ${ARGS}"; fi

# 7) Invalid URL -> refuse.
_reset; _ep 'ANTHROPIC_BASE_URL=not-a-url'; _resolve
expect "invalid url -> refuse" 1 "" "not a valid http(s) URL"

# 8) Options present with no base URL -> refuse.
_reset; _ep 'ANTHROPIC_AUTH_TOKEN=sk-x' 'ANTHROPIC_MODEL=foo'; _resolve
expect "no base url -> refuse" 1 "" "no ANTHROPIC_BASE_URL"

# 9) Malformed model label -> refuse.
_reset; _ep 'ANTHROPIC_BASE_URL=https://x.tld' 'ANTHROPIC_MODEL="has space"'; _resolve
expect "malformed model -> refuse" 1 "" "not a single printable token"

# 10) Token with whitespace -> refuse (it must not reach systemd-run).
_reset; _ep 'ANTHROPIC_BASE_URL=https://x.tld' 'ANTHROPIC_AUTH_TOKEN="sk with space"'; _resolve
expect "token with whitespace -> refuse" 1 "" "whitespace or control characters"

# 11) Missing endpoint file -> refuse (configured pointer, broken target).
_reset; printf 'CLAUDE_BASE_URL_FILE=%s\n' "${base}/nope.conf" > "${conf}"; chmod 644 "${conf}"; _resolve
expect "missing endpoint file -> refuse" 1 ""

# 12) Group/other-writable endpoint file -> refuse (untrusted; the token could be swapped).
_reset; _ep 'ANTHROPIC_BASE_URL=https://x.tld' 'ANTHROPIC_AUTH_TOKEN=sk-x'; chmod 660 "${epfile}"; _resolve
expect "group-writable endpoint file -> refuse" 1 ""

# 13) A group/other-writable operator.conf holding the pointer -> refuse, naming what the predicate read: the pointer is
#     no longer root's decision alone. The mode is read back before the run, and case 2 is the trusted control.
_reset; _ep 'ANTHROPIC_BASE_URL=https://x.tld' 'ANTHROPIC_AUTH_TOKEN=sk-x'; chmod 646 "${conf}"
if [[ "$(stat -c '%u %a' "${conf}")" != "0 646" ]]; then
    fail "fixture: operator.conf is not root-owned 646 ($(stat -c '%u %a' "${conf}"))"
else
    _resolve
    expect "world-writable operator.conf with a pointer -> refuse" 1 "" "is not root's alone (owner=0 mode=646"
fi

# 14) The same operator.conf without the key -> no endpoint, no refusal: an absent pointer is the baseline whatever
#     the file's trust, the order the prompt resolver takes.
_reset; : > "${conf}"; chmod 646 "${conf}"; _resolve
expect "world-writable operator.conf without a pointer -> no args" 0 ""

# 15) An operator.conf the reading account cannot read -> refuse under MSG-U3X7: whether a pointer is configured is
#     unknown, and starting at the default endpoint could run a session the operator did not set up. Root reads every
#     file, so the resolver runs as the projects user, the account the trust predicate passes the file for and the read
#     refuses, the state the sandbox account meets at a 0600 root-owned operator.conf. The same file at 0644 is
#     the control, with the endpoint file readable to that account.
# 16) Every directory from the base down to the endpoint file must be root's alone: a group-writable base, and
#     a group-writable directory between the base and the file's own directory, each refuse naming that directory, with
#     the same nested file under a 0755 chain as the control. Each mode is read back before the run.
_reset; nested_dir="${base}/mid/leaf"; install -d -o root -g root -m 755 "${base}/mid" "${nested_dir}"
nested_ep="${nested_dir}/nested.conf"
printf 'ANTHROPIC_BASE_URL=http://localhost:8080\n' > "${nested_ep}"; chown root:root "${nested_ep}"; chmod 640 "${nested_ep}"
printf 'CLAUDE_BASE_URL_FILE=%s\n' "${nested_ep}" > "${conf}"
_resolve
expect "control: a nested endpoint under a 0755 chain resolves" 0 "--setenv=ANTHROPIC_BASE_URL=http://localhost:8080"
for chain_dir in "${base}" "${base}/mid"; do
    chmod 775 "${chain_dir}"
    if [[ "$(stat -c '%u %a' "${chain_dir}")" != "0 775" ]]; then
        fail "fixture: ${chain_dir} is not root-owned 775 ($(stat -c '%u %a' "${chain_dir}"))"
    else
        _resolve
        expect "a group-writable ${chain_dir#"${TESTDIR}/"} on the way to the endpoint file -> refuse" 1 "" \
            "${chain_dir}, on the way from ${base} to ${nested_ep}, is not root's alone (owner=0 mode=775"
    fi
    chmod 755 "${chain_dir}"
done
rm -rf "${base}/mid"

# 16b) The chain is the path as CLAUDE_BASE_URL_FILE writes it, read before canonicalization: an untrusted directory
#     holding a link back into the base, a trusted directory holding that link, and a base reached through a symlink
#     each refuse, naming the component, where realpath alone would resolve to a trusted chain. The same file named
#     directly under the base is the control.
_reset; install -d -o root -g root -m 755 "${base}/safe" "${base}/bad"
safe_ep="${base}/safe/nested.conf"
printf 'ANTHROPIC_BASE_URL=http://localhost:8080\n' > "${safe_ep}"; chown root:root "${safe_ep}"; chmod 640 "${safe_ep}"
ln -s ../safe "${base}/bad/link"
printf 'CLAUDE_BASE_URL_FILE=%s\n' "${safe_ep}" > "${conf}"; _resolve
expect "control: the endpoint named directly under the base resolves" 0 "--setenv=ANTHROPIC_BASE_URL=http://localhost:8080"
chmod 777 "${base}/bad"
if [[ "$(stat -c '%u %a' "${base}/bad")" != "0 777" ]]; then
    fail "fixture: ${base}/bad is not root-owned 777 ($(stat -c '%u %a' "${base}/bad"))"
else
    printf 'CLAUDE_BASE_URL_FILE=%s\n' "${base}/bad/link/nested.conf" > "${conf}"; _resolve
    expect "an untrusted directory holding a link back into the base -> refuse, naming it" 1 "" \
        "${base}/bad, on the way from ${base} to ${base}/bad/link/nested.conf, is not root's alone (owner=0 mode=777"
fi
chmod 755 "${base}/bad"; _resolve
expect "a link inside a trusted directory -> refuse, naming the link" 1 "" \
    "${base}/bad/link, on the way from ${base} to ${base}/bad/link/nested.conf, is not root's alone (is a symlink)"
rm -rf "${base}/safe" "${base}/bad"
ln -s "${base}" "${TESTDIR}/endpoints-link"
if [[ ! -L "${TESTDIR}/endpoints-link" ]]; then
    fail "fixture: ${TESTDIR}/endpoints-link is not a symlink"
else
    _reset; _ep 'ANTHROPIC_BASE_URL=http://localhost:8080'
    printf 'CLAUDE_BASE_URL_FILE=%s\n' "${TESTDIR}/endpoints-link/${epfile##*/}" > "${conf}"
    AI_TOOLS_ENDPOINT_BASE_DIR="${TESTDIR}/endpoints-link" _resolve
    expect "a base reached through a symlink -> refuse, naming the base" 1 "" \
        "${TESTDIR}/endpoints-link, on the way from ${TESTDIR}/endpoints-link to ${TESTDIR}/endpoints-link/${epfile##*/}, is not root's alone (is a symlink)"
fi
rm -f "${TESTDIR}/endpoints-link"

if ! command -v runuser >/dev/null 2>&1; then
    skip "unreadable operator.conf" "runuser unavailable"
else
    # _resolve_as_user : the resolver as the projects user, leaving $RET and $OUT (stdout and stderr together).
    _resolve_as_user() {
        RET=0
        # shellcheck disable=SC2016  # $1..$3 are the inner shell's positionals, passed after `_`
        OUT="$(runuser -u "${PROJECTS_USER}" -- bash -c '
            source "$1" || exit 9
            export AI_TOOLS_ENDPOINT_BASE_DIR="$2"
            RESULT=()
            ai_tools_claude_endpoint__resolve_setenv_args RESULT "$3" || exit $?
            printf "ARGS=%s\n" "${RESULT[*]-}"' _ "${LIB}" "${base}" "${conf}" 2>&1)" || RET=$?
    }
    _reset; _ep 'ANTHROPIC_BASE_URL=http://localhost:8080'; chmod 644 "${epfile}"; chmod 600 "${conf}"
    if [[ "$(stat -c '%u %a' "${conf}")" != "0 600" ]]; then
        fail "fixture: operator.conf is not root-owned 600 ($(stat -c '%u %a' "${conf}"))"
    else
        _resolve_as_user
        if [[ "${RET}" -eq 1 ]]; then
            assert_msg MSG-U3X7 "${OUT}" "an operator.conf the account cannot read refuses the endpoint"
        else
            fail "an operator.conf the account cannot read did not refuse (rc ${RET}): ${OUT}"
        fi
    fi
    chmod 644 "${conf}"
    _resolve_as_user
    if [[ "${RET}" -eq 0 && "${OUT}" == *"ARGS=--setenv=ANTHROPIC_BASE_URL=http://localhost:8080"* ]]; then
        pass "control: the same operator.conf at 0644 resolves the endpoint for that account"
    else
        fail "control: a readable operator.conf did not resolve (rc ${RET}): ${OUT}"
    fi

    # 17) An endpoint file the reading account cannot read -> refuse under MSG-Z5R6, where a read taken as an inert
    #     file would start the session at the default endpoint. The 0644 file of the control above is the control.
    chmod 600 "${epfile}"
    if [[ "$(stat -c '%u %a' "${epfile}")" != "0 600" ]]; then
        fail "fixture: the endpoint file is not root-owned 600 ($(stat -c '%u %a' "${epfile}"))"
    else
        _resolve_as_user
        if [[ "${RET}" -eq 1 ]]; then
            assert_msg MSG-Z5R6 "${OUT}" "an endpoint file the account cannot read refuses the endpoint"
        else
            fail "an endpoint file the account cannot read did not refuse (rc ${RET}): ${OUT}"
        fi
    fi
fi

finish
