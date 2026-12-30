#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/lib/harness.sh
# Shared harness sourced by every test file. Provides the result counters, a /tmp testdir boundary with automatic
# teardown, a dummy-allowlist fixture, and the permission helper.
#
# Hermeticity contract (see .claude/rules/tests.rule.md): a test works ONLY inside its own /tmp testdir, builds its
# fixtures there with known content, never reads or writes the operator's real files, and removes everything it created
# on exit.

set -euo pipefail

# git exports GIT_DIR and GIT_INDEX_FILE to a hook it runs in a linked worktree, and each names the caller's repository
# to every git command whatever `-C` says, so a fixture's commit would land there. git lists the variables of that kind.
if command -v git >/dev/null 2>&1; then
    while IFS= read -r _git_variable; do unset "${_git_variable}"; done < <(git rev-parse --local-env-vars)
    unset _git_variable
fi

declare -i _pass=0 _fail=0 _skip=0

# _san <text>: reduce text to printable ASCII (0x20-0x7E): a newline becomes the two characters '\n' and a tab '\t',
# so a multi-line output quoted in a result reads with its breaks while the result stays one line, and every other byte
# becomes '?'. Result messages interpolate values that may carry crafted control/bidi bytes -- a filename fixture,
# a daemon reply relayed verbatim, or a sanitizer's own output on the regression the assertion just caught. The suite
# runs as ROOT via sudo, often on a live host, and run.sh tees every line to the terminal, so a raw byte reaching
# stdout/stderr could inject a terminal escape or bidi reordering. This is the suite-wide net: sanitize at the point
# every result is printed, so no individual test can emit a dangerous byte regardless of what it interpolates. Byte-wise
# under a forced C locale, so it is locale-independent and neutralizes multi-byte sequences too. (An individual test may
# still hex-render a value for a better diagnostic.)
_san() {
    local LC_ALL=C s="${1//$'\n'/\\n}"
    s="${s//$'\t'/\\t}"
    printf '%s' "${s//[^[:print:]]/?}"
}

# Colour on the RESULT WORD only, so a long run reads at a glance. Enabled when stdout is a terminal,
# or when AI_TOOLS_TEST_COLOR=1 -- run.sh and install.sh set that because they pipe this output through tee, which makes
# the tty test false while a terminal is still reading it. These are fixed constants chosen here, never interpolated
# from a test, so _san's guarantee that no test-supplied byte reaches the terminal as an escape is unchanged. Messages
# stay uncoloured, so a grep for a result message keeps matching; a grep anchored on the WORD must allow the prefix (see
# run.sh's failure summary).
if [[ -t 1 || "${AI_TOOLS_TEST_COLOR:-0}" == "1" ]]; then
    _C_PASS=$'\033[32m' _C_FAIL=$'\033[31m' _C_SKIP=$'\033[33m' _C_NOTE=$'\033[2m' _C_OFF=$'\033[0m'
else
    _C_PASS='' _C_FAIL='' _C_SKIP='' _C_NOTE='' _C_OFF=''
fi

pass()    { printf '  %sPASS%s  %s\n' "${_C_PASS}" "${_C_OFF}" "$(_san "$*")";            _pass=$(( _pass + 1 )); }
fail()    { printf '  %sFAIL%s  %s\n' "${_C_FAIL}" "${_C_OFF}" "$(_san "$*")" >&2;        _fail=$(( _fail + 1 )); }
skip()    { printf '  %sSKIP%s  %s  (%s)\n' "${_C_SKIP}" "${_C_OFF}" "$(_san "$1")" "$(_san "$2")"; _skip=$(( _skip + 1 )); }
# note <subject> <detail>: report which supported state a host is in. Increments no counter, so it stays out of run.sh's
# no-coverage notice; a check that could not run emits skip instead.
note()    { printf '  %sNOTE%s  %s  (%s)\n' "${_C_NOTE}" "${_C_OFF}" "$(_san "$1")" "$(_san "$2")"; }
section() { printf '\n── %s\n' "$(_san "$*")"; }
# skip_required <subject> <reason>: a check whose prerequisite every full install meets could not run. It is a skip
# in a lenient run, where a partial or development install may lack the prerequisite, and a FAIL under
# AI_TOOLS_TEST_STRICT=1, the full-install gate: run.sh's no-coverage notice counts a file's passes, so a skip in a file
# whose other checks passed does not reach it.
skip_required() {
    if [[ "${AI_TOOLS_TEST_STRICT:-0}" == 1 ]]; then
        fail "$1: $2 (AI_TOOLS_TEST_STRICT=1 requires it)"
    else
        skip "$1" "$2"
    fi
}

# select_utf8_locale <var> <what>: assign to <var> an installed UTF-8 locale a row can run its subject under: C.UTF-8
# where `locale -a` lists it, else the first English one, named on a NOTE line, since a translated locale also changes
# the type names stat prints. A candidate counts where `locale charmap` reads UTF-8 under it: en_IN is UTF-8
# without saying so, en_GB is ISO-8859-1, and a locale that does not load reads as ASCII. Where none qualifies, SKIP
# naming <what>, assign the empty string and return 1.
select_utf8_locale() {
    local -n _locale_into="$1"
    local _locale_name _locale_names
    _locale_into=""
    _locale_names="$(locale -a 2>/dev/null || true)"
    if [[ "$(LC_ALL=C.UTF-8 locale charmap 2>/dev/null)" == UTF-8 ]] && grep -qiE '^c\.utf-?8$' <<<"${_locale_names}"; then
        _locale_into="C.UTF-8"; return 0
    fi
    while IFS= read -r _locale_name; do
        [[ "${_locale_name}" =~ ^en_[A-Z]+(\..*)?$ ]] || continue
        [[ "$(LC_ALL="${_locale_name}" locale charmap 2>/dev/null)" == UTF-8 ]] || continue
        _locale_into="${_locale_name}"
        note "$2" "run under ${_locale_name}, since C.UTF-8 is not installed"
        return 0
    done <<<"${_locale_names}"
    skip "$2" "neither C.UTF-8 nor an English UTF-8 locale is installed"
    return 1
}

# select_translated_stat <locale-var> <language-var> <what>: assign an English UTF-8 locale and a LANGUAGE value
# that together make the installed stat print a translated name for a directory, a file and an empty file. C.UTF-8
# does not qualify, since gettext ignores LANGUAGE under it. Where no pair qualifies, SKIP naming <what>, assign empty
# strings and return 1.
select_translated_stat() {
    local -n _translated_locale_into="$1" _translated_language_into="$2"
    local _locale_name _language _names _probe
    _translated_locale_into="" _translated_language_into=""
    _probe="$(mktemp -d "${TESTDIR}/translated-stat.XXXXXX")"; : > "${_probe}/empty"; printf 'x\n' > "${_probe}/file"
    while IFS= read -r _locale_name; do
        [[ "${_locale_name}" =~ ^en_[A-Z]+(\..*)?$ ]] || continue
        [[ "$(LC_ALL="${_locale_name}" locale charmap 2>/dev/null)" == UTF-8 ]] || continue
        for _language in cs de fr es pl ja; do
            _names="$(LC_ALL="${_locale_name}" LANGUAGE="${_language}" stat -c %F -- "${_probe}" "${_probe}/file" "${_probe}/empty")" || continue
            grep -qxE 'directory|regular file|regular empty file' <<<"${_names}" && continue
            _translated_locale_into="${_locale_name}" _translated_language_into="${_language}"
            return 0
        done
    done < <(locale -a 2>/dev/null)
    skip "$3" "no English UTF-8 locale with a translation of stat's type names is installed"
    return 1
}

# report_row <name> <status> [<observed>]: PASS where <status> is 0 and FAIL otherwise. The result line holds <name>
# alone whatever the status, so a reader of a transcript matches one whole line; a failure's <observed> state goes
# on a NOTE line.
report_row() {
    if (( $2 == 0 )); then pass "$1"; else fail "$1"; note "observed" "${3:-no detail}"; fi
}

# assert_msg <code> <output> [<what>]: PASS when <output> carries the message code <code> on a line of its own --
# where every emitter and local die()/warn() puts a leading code in plain mode -- and FAIL otherwise, quoting
# the output's head. A test asserts a code for the identity of a refusal or a warning and greps prose only for content,
# so the wording is free to change (messaging.rule.md).
assert_msg() {
    local code="$1" output="$2" what="${3:-emits ${1}}"
    if grep -qxF -- "${code}" <<<"${output}"; then
        pass "${what}"
    else
        fail "${what}: ${code} absent from output: $(head -c 300 <<<"${output}" | tr '\n' '|')"
    fi
}

# perm <path>: the rwx permission bits only, as octal (masks setgid/setuid/sticky). GNU coreutils `chmod` with a numeric
# mode does NOT clear a directory's setgid bit, and a testdir created under a setgid parent inherits it, so mode
# assertions compare the low 3 octal digits via this helper, not the raw `stat %a`. `8#` keeps it base-8 in any shell.
perm() { local m; m="$(stat -c '%a' "$1" 2>/dev/null)"; printf '%o' "$(( 8#${m:-0} & 8#777 ))"; }

# is_listed <word> <item>... : succeed when <word> is one of the items. The items are compared in the shell, since
# a list piped into `grep -q` is the shape ref-section-d9x2 rules out (.claude/rules/shellcheck.rule.md).
is_listed() { local word="$1" item; shift; for item in "$@"; do [[ "${item}" == "${word}" ]] && return 0; done; return 1; }

# check_file <path> <owner> <group> <mode>: PASS when the file's actual owner, group, and octal mode all match; FAIL
# (naming the mismatch) otherwise, or when the path is absent. Used by the integration suite to assert deployed-artifact
# ownership/permissions.
check_file() {
    local file="$1" exp_owner="$2" exp_group="$3" exp_mode="$4"
    if [[ ! -e "${file}" ]]; then
        fail "${file}: MISSING"
        return
    fi
    local act_owner act_group act_mode ok=true
    act_owner="$(stat -c '%U' "${file}")"
    act_group="$(stat -c '%G' "${file}")"
    act_mode="$( stat -c '%a' "${file}")"
    [[ "${act_owner}" == "${exp_owner}" ]] || ok=false
    [[ "${act_group}" == "${exp_group}" ]] || ok=false
    [[ "${act_mode}"  == "${exp_mode}"  ]] || ok=false
    if ${ok}; then
        pass "${file}  (${exp_owner}:${exp_group} ${exp_mode})"
    else
        fail "${file}: expected ${exp_owner}:${exp_group} ${exp_mode}, got ${act_owner}:${act_group} ${act_mode}"
    fi
}

# check_file_optional <path> <owner> <group> <mode>: like check_file, but a missing path is a SKIP, not a FAIL --
# for artifacts created on demand (a per-operator override file, a %ghost log written on first use) that are
# legitimately absent on a fresh install yet, when present, must still match the model.
check_file_optional() {
    [[ -e "$1" ]] || { skip "$1" "absent until created on demand"; return; }
    check_file "$@"
}

# require_root: abort unless run as root. Helper tests set arbitrary ownership/ACLs and create third-party-owned
# fixtures, which needs root; the suites are invoked via sudo.
require_root() {
    [[ "${EUID}" -eq 0 ]] || { echo "error: run with sudo" >&2; exit 1; }
}

# as_sandbox <command> [arg...]: run a command as the sandbox account through the one route root takes to a file
# that account can write -- sandbox-exec.lib.sh's ai_tools_sandbox_exec__run_as_sandbox: no controlling terminal,
# no inherited descriptor, a clean environment (a case passes what the command needs with a leading `env NAME=value`),
# each stream through the log allowlist, and a bound on the run. The installed library, else the checkout's;
# without either the call fails and says so, since a plain runuser would hand the child root's terminal and environment.
as_sandbox() {
    if ! declare -F ai_tools_sandbox_exec__run_as_sandbox >/dev/null 2>&1; then
        local candidate
        for candidate in /usr/local/lib/ai-tools/sandbox-exec.lib.sh \
                "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/src/usr/local/lib/ai-tools/sandbox-exec.lib.sh"; do
            # shellcheck source=/dev/null
            [[ -r "${candidate}" ]] && source "${candidate}" && break
        done
        declare -F ai_tools_sandbox_exec__run_as_sandbox >/dev/null 2>&1 \
            || { printf 'as_sandbox: sandbox-exec.lib.sh is neither installed nor in the checkout\n' >&2; return 1; }
    fi
    ai_tools_sandbox_exec__run_as_sandbox "${SANDBOX_USER}" "$@"
}

# require_account_switch <subject>: prove, ahead of a boundary file's first probe, that runuser runs a command
# as the sandbox account. A probe that tries an operation as the account and reads the state after it cannot tell
# a refusal from a command that did not start, so a file whose switch does not answer reports one failure and ends.
require_account_switch() {
    local status=0 answer want
    want="switched to $(id -u "${SANDBOX_USER}" 2>/dev/null || printf 'no account')"
    # shellcheck disable=SC2016  # the account's shell expands EUID
    answer="$(runuser -u "${SANDBOX_USER}" -- /usr/bin/bash -c 'printf "switched to %s" "${EUID}"' 2>/dev/null)" \
        || status=$?
    [[ "${status}" != 0 || "${answer}" != "${want}" ]] || return 0
    fail "control: runuser did not run a command as ${SANDBOX_USER} (status ${status}, printed '${answer:0:80}'), so $1 is not probed"
    finish || true
    exit 1
}

# probe_agent_access <r|w|x> <path>: ask as the sandbox account whether it may read, write or execute <path>, and set
# AGENT_ACCESS to granted, denied or unmeasured, with the reason for the last in AGENT_ACCESS_FAULT. The child prints
# its verdict, since the status alone holds two facts: runuser exits 1, 126 or 127 where it did not start the child,
# and `test` exits 1 for a denial. The result is in globals, so a call inside `$(...)` loses it.
probe_agent_access() {
    local status=0 answer
    # shellcheck disable=SC2016  # the account's shell expands these
    answer="$(runuser -u "${SANDBOX_USER}" -- /usr/bin/bash -c '
        test "-$1" "$2"
        case $? in 0) printf granted ;; 1) printf denied ;; esac' _ "$1" "$2" 2>/dev/null)" || status=$?
    AGENT_ACCESS=unmeasured
    AGENT_ACCESS_FAULT="test -$1 $2 as ${SANDBOX_USER} gave no verdict (status ${status}, printed '${answer:0:80}')"
    [[ "${status}" == 0 && ( "${answer}" == granted || "${answer}" == denied ) ]] || return 0
    AGENT_ACCESS="${answer}" AGENT_ACCESS_FAULT=""
}

# check_agent_access <granted|denied> <r|w|x> <path> <fail-text>: succeed where the probe gives the expected verdict.
# Otherwise report a FAIL, <fail-text> for the other verdict and `not measured` with the reason for none, and return 1,
# so a row over several probes keeps its PASS for the case in which each one succeeded.
check_agent_access() {
    probe_agent_access "$2" "$3"
    [[ "${AGENT_ACCESS}" != "$1" ]] || return 0
    if [[ "${AGENT_ACCESS}" == unmeasured ]]; then
        fail "not measured: ${AGENT_ACCESS_FAULT}"
    else
        fail "$4"
    fi
    return 1
}

# assert_agent_access <granted|denied> <r|w|x> <path> <pass-text> <fail-text>: the row of one probe.
assert_agent_access() {
    if check_agent_access "$1" "$2" "$3" "$5"; then pass "$4"; fi
}

# assert_agent_refused <refusal> <pass-text> <fail-text> <command> [<arg>...]: the row of a command the sandbox account
# must be refused. The account's shell runs it under LC_ALL=C and hands back its status and stderr. PASS needs
# a non-zero status and a line of stderr matching <refusal>, an extended regular expression; status 0 is <fail-text>,
# and any other result is `not measured`, since a command also exits non-zero where what it asks is not running.
assert_agent_refused() {
    local refusal="$1" pass_text="$2" fail_text="$3" status=0 answer message=""
    shift 3
    # shellcheck disable=SC2016  # the account's shell expands these
    answer="$(runuser -u "${SANDBOX_USER}" -- /usr/bin/bash -c '
        message="$(LC_ALL=C "$@" 2>&1 >/dev/null </dev/null)"
        printf "exited %s\n%s" "$?" "${message}"' _ "$@" 2>/dev/null)" || status=$?
    [[ "${answer}" != *$'\n'* ]] || message="${answer#*$'\n'}"
    if [[ "${status}" != 0 || ! "${answer%%$'\n'*}" =~ ^exited\ ([0-9]+)$ ]]; then
        fail "not measured: '$*' as ${SANDBOX_USER} did not report its exit (runuser status ${status})"
    elif [[ "${BASH_REMATCH[1]}" == 0 ]]; then
        fail "${fail_text}"
    elif grep -qE -- "${refusal}" <<<"${message}"; then
        pass "${pass_text}"
    else
        fail "not measured: '$*' as ${SANDBOX_USER} exited ${BASH_REMATCH[1]} without a refusal of access: ${message%%$'\n'*}"
    fi
}

# toml_python: print the name of an interpreter that parses TOML -- tomllib in the standard library (Python 3.11+),
# or the tomli backport it was taken from (python3-tomli in EL9's AppStream, for the 3.9 there) -- trying the stock
# python3 first, then the versioned interpreters EL9 ships beside it; fail without output where none can. Two checks
# parse a codex file as codex does and skip through this, naming the package; no deployed file parses TOML,
# so the package requirement stays python3. A snippet imports tomllib and falls back to tomli under the same name.
toml_python() {
    local interpreter
    for interpreter in python3 python3.12 python3.11; do
        command -v "${interpreter}" >/dev/null 2>&1 || continue
        if "${interpreter}" -c $'try:\n    import tomllib\nexcept ImportError:\n    import tomli' 2>/dev/null; then
            printf '%s' "${interpreter}"
            return 0
        fi
    done
    return 1
}

# provisioned_agent: succeed when an enabled agent's stable launcher symlink exists (under AI_TOOLS_LAUNCHER_DIR,
# the locked bin directory by default) -- the read the CLI's bootstrap gate, the wrapper's launcher gate and the shim's
# enabled-set check each make through the deployed resolver. A file that drives any of them past that gate asks this
# first and skips through skip_unprovisioned, so a host with no agent enabled or provisioned reports one skip per file
# naming the one remedy, where every case would otherwise refuse under a code it did not ask about. Read in a child
# shell: the resolver pulls conf.lib.sh, which several files source themselves.
provisioned_agent() {
    [[ -n "$(provisioned_launchers)" ]]
}
# provisioned_launchers: print `agent<TAB>launcher` for every enabled agent whose stable launcher link exists,
# in the resolver's order. A case driving an agent-agnostic mechanism -- the shim, the launcher-symlink helper,
# the handback verbs -- takes its agent from here rather than naming one, so it runs on a host with any agent enabled
# and no case is tied to a shipped manifest.
provisioned_launchers() {
    bash -c 'source /usr/local/lib/ai-tools/providers.lib.sh 2>/dev/null || exit 0
        declare -F ai_tools_providers__list_enabled_agents >/dev/null 2>&1 || exit 0
        while IFS=$'"'"'\t'"'"' read -r agent _ launcher; do
            [[ -n "${agent}" && -n "${launcher}" && -L "$1/${launcher}" ]] && printf "%s\t%s\n" "${agent}" "${launcher}"
        done < <(ai_tools_providers__list_enabled_agents 2>/dev/null)
        exit 0' _ "${AI_TOOLS_LAUNCHER_DIR:-/opt/ai-tools/bin}"
}
# ready_launchers: the provisioned_launchers lines whose agent passes entrypoint_ready.
ready_launchers() {
    local agent launcher
    while IFS=$'\t' read -r agent launcher; do
        entrypoint_ready "${agent}" && printf '%s\t%s\n' "${agent}" "${launcher}"
    done < <(provisioned_launchers)
    return 0
}
# skip_unprovisioned <what>: the one skip line for that state, naming the command that provisions.
skip_unprovisioned() {
    skip "$1" "host not provisioned: no enabled agent has a launcher link under ${AI_TOOLS_LAUNCHER_DIR:-/opt/ai-tools/bin} -- run: sudo ai-tools-admin system bootstrap"
}

# entrypoint_ready <agent>: succeed when <agent>'s stable launcher resolves to a file its manifest's entrypoint_fcontext
# matches and, where confinement is expected (SELinux enforcing with the ai_tools file contexts live, the read
# ai-tools-run's preflight makes), that file carries ai_tools_exec_t. A case that needs the launch preflight,
# the launcher-symlink helper or the handback SYMLINK verb to accept the entrypoint takes its agents
# from ready_launchers and skips through skip_entrypoint_unready when that prints nothing, so one failing entrypoint
# reports as the check that owns it (integration/selinux.sh, the declared-rule section) and a skip in each file
# that depends on it. An agent whose manifest does not declare a pattern reads as not ready, since those cases drive
# an entrypoint rule. Reads the toolchain, so run as root.
entrypoint_ready() {
    bash -c 'source /usr/local/lib/ai-tools/providers.lib.sh 2>/dev/null || exit 1
        declare -F ai_tools_providers__read_agent_manifest_field >/dev/null 2>&1 || exit 1
        launcher="$(ai_tools_providers__read_agent_manifest_field "$1" launcher 2>/dev/null)" || exit 1
        pattern="$(ai_tools_providers__read_agent_manifest_field "$1" entrypoint_fcontext 2>/dev/null)" || exit 1
        [[ -n "${launcher}" && -n "${pattern}" ]] || exit 1
        resolved="$(realpath -e "$2/${launcher}" 2>/dev/null)" || exit 1
        [[ "${resolved}" =~ ^(${pattern})$ ]] || exit 1
        if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" == Enforcing ]] \
                && [[ "$(matchpathcon -n /opt/ai-tools/.config 2>/dev/null | cut -d: -f3)" == ai_tools_home_t ]]; then
            [[ "$(stat -c %C -- "${resolved}" 2>/dev/null | cut -d: -f3)" == ai_tools_exec_t ]] || exit 1
        fi
        exit 0' _ "$1" "${AI_TOOLS_LAUNCHER_DIR:-/opt/ai-tools/bin}"
}
# skip_entrypoint_unready <what>: the one skip line for a host where no provisioned agent passes entrypoint_ready,
# naming the command that reports the cause.
skip_entrypoint_unready() {
    skip "$1" "no enabled agent's launcher resolves to the labelled entrypoint its manifest declares -- sudo ai-tools-admin system entrypoints relabel names the cause"
}

# is_required_dac_only_host: succeed where AI_TOOLS_REQUIRE_SELINUX makes every launch on this host refuse (MSG-W2G6),
# read through the installed ai_tools_confinement__read_required_dac_only_state. A row whose subject sits past
# the launch verdict asserts that refusal there, since the host is in a state the shim refuses on.
is_required_dac_only_host() {
    bash -c 'source /usr/local/lib/ai-tools/conf.lib.sh 2>/dev/null || exit 1
        source /usr/local/lib/ai-tools/confinement.lib.sh 2>/dev/null || exit 1
        declare -F ai_tools_confinement__read_required_dac_only_state >/dev/null 2>&1 || exit 1
        ai_tools_confinement__read_required_dac_only_state "$1" >/dev/null' _ \
        "${AI_TOOLS_OPERATOR_CONF:-/etc/ai-tools/operator.conf}"
}

# The unprivileged project user (and the sandbox account) the helpers collaborate with, derived from the invocation --
# never hard-coded. Three cases, because not every suite needs root: under sudo it is the operator who invoked it; run
# DIRECTLY as an unprivileged user (which the pure library suites support -- they stub what they drive and build
# fixtures they own) the invoker is that user; run as root with no sudo context there is no unprivileged identity
# to derive and no default to guess from, so refuse -- fixtures would be built root-owned and every owner guard
# under test would skip them, passing the suite while proving no property.
if [[ -n "${SUDO_USER:-}" ]]; then
    PROJECTS_USER="${SUDO_USER}"
elif [[ "${EUID}" -ne 0 ]]; then
    PROJECTS_USER="$(id -un)"
else
    echo "error: invoke via sudo, not as root directly" >&2
    exit 1
fi
PROJECTS_GROUP="$(id -gn "${PROJECTS_USER}")"
PROJECTS_HOME="$(getent passwd "${PROJECTS_USER}" | cut -d: -f6)"
PROJECTS_UID="$(id -u "${PROJECTS_USER}")"
readonly PROJECTS_USER PROJECTS_GROUP PROJECTS_HOME PROJECTS_UID
readonly SANDBOX_USER="ai-tools"
readonly SANDBOX_GROUP="ai-tools"

# Every path a test creates outside its own testdir is named by one rule, so a leftover is recognisable as this suite's
# and a sweep can find it without guessing:
#
#     .ai-tools-test-<group>-<thing>-XXXXXX
#
# <group> is the category directory the file runs from (unit, integration, boundary; the operator-run script
# under manual/ names itself, and run.sh takes `run` for the transcript directory of a `-j` run), <thing> names
# what the path is for (the file's stem for its testdir; homelock, victim, c3 for a single fixture), and XXXXXX is six
# random alphanumerics, mktemp's own. The leading dot keeps a leftover out of a plain listing and gives the residue
# sweep (tests/lib/residue.sh, run by run.sh before every run) one pattern to match. The mk_fixture_* helpers create
# AND register in one call, so a fixture cannot be born outside the teardown list; a test that must name a path
# before it exists (a probe the agent is asked to create) takes the name from ai_test_name and registers it itself.
readonly AI_TOOLS_TEST_PREFIX=".ai-tools-test"
TEST_GROUP="$(basename "$(cd "$(dirname "$0")" && pwd)")"
TEST_STEM="$(basename "$0" .sh)"
readonly TEST_GROUP TEST_STEM

# ai_test_name <thing>: PRINT a fresh fixture name under the rule (not created, not registered).
ai_test_name() {
    local random
    random="$(head -c 256 /dev/urandom | tr -dc 'A-Za-z0-9')"
    printf '%s-%s-%s-%s' "${AI_TOOLS_TEST_PREFIX}" "${TEST_GROUP}" "$1" "${random:0:6}"
}
# mk_fixture_dir <var> <parent> <thing> / mk_fixture_file <var> <parent> <thing>: create a fixture under <parent>
# (mktemp: unique, born 0700/0600) named by the rule, register it for teardown, and assign its path to the caller's
# variable <var>. The path is ASSIGNED, never printed: a `$(...)` capture would run the registration in a subshell
# and lose it, leaving the fixture outside the teardown list. The caller sets the mode and owner the case needs.
mk_fixture_dir() {
    local -n _out="$1"
    _out="$(mktemp -d "$2/${AI_TOOLS_TEST_PREFIX}-${TEST_GROUP}-$3-XXXXXX")" || return 1
    _cleanup+=("${_out}")
}
mk_fixture_file() {
    local -n _out="$1"
    _out="$(mktemp "$2/${AI_TOOLS_TEST_PREFIX}-${TEST_GROUP}-$3-XXXXXX")" || return 1
    _cleanup+=("${_out}")
}

# find_unprotected_path_component <dir> <uid>...: print the first of <dir> and its ancestors where an account outside
# <uid> could replace an entry, as `<path> (<uid> <mode>)`, and no line where the whole chain is protected. An owner
# the caller passes is not held out: it can rename an entry in a directory it owns. A component is protected while it is
# a directory and not a link, owned by one of <uid>, and either without group and other write or sticky, since a sticky
# directory lets an account rename only the entries it owns; a component stat cannot read prints `unreadable`
# and is not protected. The first step of the fixture rule (tests.rule.md, ref-section-j9n3).
find_unprotected_path_component() {
    local dir="$1" meta owner mode allowed protected
    shift
    while :; do
        meta="$(stat -c '%u %a' -- "${dir}" 2>/dev/null)" || meta=""
        owner="${meta%% *}"; mode="${meta##* }"
        protected=0
        if [[ -n "${meta}" && ! -L "${dir}" && -d "${dir}" && "${mode}" =~ ^[0-7]+$ ]]; then
            for allowed in "$@"; do
                [[ "${owner}" == "${allowed}" ]] && protected=1
            done
            (( protected && (0${mode} & 022) != 0 && (0${mode} & 01000) == 0 )) && protected=0
        fi
        if (( ! protected )); then
            printf '%s (%s)\n' "${dir}" "${meta:-unreadable}"
            return 0
        fi
        [[ "${dir}" != / ]] || return 0
        dir="$(dirname -- "${dir}")"
    done
}

# clear_default_acl <dir>: remove <dir>'s default ACL, and succeed only when getfacl then reads none, so an entry
# created inside takes its mode from the creating process alone. A read that cannot be made fails, as an ACL left
# in place does. The second step of the fixture rule (tests.rule.md, ref-section-j9n3).
clear_default_acl() {
    local acl
    setfacl -k -- "$1" 2>/dev/null || return 1
    acl="$(getfacl -d --omit-header -- "$1" 2>/dev/null)" || return 1
    [[ -z "${acl//[[:space:]]/}" ]]
}

# Teardown removes every artifact a test registered, on any exit. Nothing outside these paths is ever touched. It
# returns success unconditionally: it runs in the EXIT trap, and under `set -e` a non-zero teardown status -- e.g.
# the empty-_cleanup loop where the final `[[ -n "" ]]` is false, or an `rm` of an already-gone path -- would otherwise
# become the script's exit status and mask an all-PASS run as a failure. The result comes from finish. The trap also
# fires on the SIGTERM run.sh's per-file timeout sends, so a file killed on its budget still tears down; only a SIGKILL
# or a failed rm leaves residue, which the pre-run sweep then reports and removes.
#
# on_teardown registers one non-path cleanup command -- state that is not a file to unlink -- run directly (no eval;
# best-effort, output discarded) after the path sweep, in registration order. Each call is kept in its own array
# (a nameref, so no eval), so a file may register several. The live cases: the bridge integration test clearing
# the transient `ai-tools-handback@*` instances its negative cases leave FAILED, and the stop test killing its fixture
# cgroup. Quote a glob you want passed to the command literally (systemd does its own unit-name matching):
# `on_teardown systemctl reset-failed 'ai-tools-handback@*'`.
declare -a _cleanup=()
declare -i _teardown_n=0
on_teardown() {
    local -n _register_into="_teardown_cmd_${_teardown_n}"
    _register_into=("$@")
    _teardown_n+=1
}
_teardown() {
    local p i
    for p in "${_cleanup[@]:-}"; do [[ -n "${p}" ]] && rm -rf "${p}"; done
    for (( i = 0; i < _teardown_n; i++ )); do
        local -n _run_from="_teardown_cmd_${i}"
        # Best-effort: under the file's `set -e` a command that fails here would end the trap, and every command
        # registered after it would not run.
        "${_run_from[@]}" >/dev/null 2>&1 || true
        unset -n _run_from
    done
    return 0
}
trap _teardown EXIT

# Redirect the helpers' root-only file logs (chown.log, setgid.log, setfacl.log, ...) away from the production
# /var/log/ai-tools into a throwaway dir, so a test run never appends to -- or raises spurious ERROR lines
# in (a negative-path test feeds a helper /etc/passwd, a missing group, a bogus version) -- the real operation trail.
# AI_TOOLS_LOG_DIR is a root-only test hook (tests.rule.md, ref-section-b4y9), and a helper the live daemon execs keeps
# the real dir. Registered for teardown.
_test_logdir=""; mk_fixture_dir _test_logdir /tmp "${TEST_STEM}-log"
export AI_TOOLS_LOG_DIR="${_test_logdir}"

# extract_function <file> <name>: print the definition of the shell function <name> from <file>, for a test that drives
# one function of an installed helper with the globals it reads set and its collaborators sourced or stubbed. A helper's
# top level runs its gates and its walk when sourced, so the function is read as text instead. The definition opens
# with `<name>()` at column 0 and its `{` on the same line, and ends at the first `}` of that line, or at the start
# of a later one, up to which bash parses the text as whole. A name the file does not define so prints nothing
# and returns 0, since a failed assignment would end the caller ahead of its own report: the caller tests each text
# for empty before it joins or evals one, or takes read_functions, which does.
extract_function() {
    local line text="" rest
    while IFS= read -r line || [[ -n "${line}" ]]; do
        if [[ -z "${text}" ]]; then
            rest="${line}"
            while [[ "${rest}" == *'}'* ]]; do
                text+="${rest%%'}'*}}" rest="${rest#*'}'}"
                if bash -n <<<"${text}" 2>/dev/null; then printf '%s\n' "${text}"; return 0; fi
            done
            text="${line}"
        elif [[ "${line}" == '}'* ]] && bash -n <<<"${text}"$'\n}' 2>/dev/null; then
            printf '%s\n}\n' "${text}"
            return 0
        else
            text+=$'\n'"${line}"
        fi
    done < <(sed -n "/^$2()[[:space:]]*{/,\$p" -- "$1")
    return 0
}

# read_functions <var> <file> <name>...: set <var> to the definitions of the named functions, one after another, ready
# for an eval. Each name <file> does not define is a FAIL that names it, and <var> is then empty and the status 1:
# a text joined from two extractions is not empty where one of them is. Assigned and not printed, as mk_fixture_dir is.
read_functions() {
    local -n _functions_into="$1"
    local _functions_file="$2" _functions_name _functions_text _functions_missing=0
    shift 2
    _functions_into=""
    for _functions_name in "$@"; do
        _functions_text="$(extract_function "${_functions_file}" "${_functions_name}")"
        if [[ -z "${_functions_text}" ]]; then
            fail "${_functions_file} does not define ${_functions_name}() in the form extract_function reads, so what it does is not driven"
            _functions_missing=1
        fi
        _functions_into+="${_functions_text}"$'\n'
    done
    (( _functions_missing == 0 )) || { _functions_into=""; return 1; }
}

# mktestdir: create THE dedicated /tmp boundary for this test (named by the fixture rule, with the file's stem as its
# thing) and register it for teardown. Mode 0755 so a `runuser -u ai-tools` boundary check can traverse in to a fixture
# (the fixture's own mode is what the check exercises). Sets the global TESTDIR.
mktestdir() {
    local unprotected
    # Root creates the testdir under /tmp and changes it by path, so /tmp and each ancestor are checked first
    # (tests.rule.md, ref-section-j9n3). A /tmp that fails the check ends the file before the testdir exists.
    unprotected="$(find_unprotected_path_component /tmp 0)"
    if [[ -n "${unprotected}" ]]; then
        fail "the testdir: another account could replace an entry in ${unprotected}, so no testdir is made there"
        finish || true
        exit 1
    fi
    mk_fixture_dir TESTDIR /tmp "${TEST_STEM}"
    chmod 0755 "${TESTDIR}"
}

# mk_allowlist <line>...: write a dummy project registry, TESTDIR/project-registry, with the format marker as its first
# line and the given KNOWN content after it (one entry per line; '!' and '%' lines are an excluded path and a disabled
# project, exactly as in production), and point the deployed helpers at it via the AI_TOOLS_ALLOWLIST test hook.
# A registry without the marker is refused whole, so a test of a legacy file writes that file by name. Also seeds
# a matching operator.conf fixture (mk_operator) so the helpers resolve the same identity the fixtures are owned by.
# Exported so a helper run as a child process inherits both.
mk_allowlist() {
    printf '%s\n' "# ai-tools-project-registry-format: 1.0" "$@" > "${TESTDIR}/project-registry"
    export AI_TOOLS_ALLOWLIST="${TESTDIR}/project-registry"
    mk_operator
}

# mk_operator: write a dummy operator.conf in TESTDIR naming the test's projects user (the real SUDO_USER the fixtures
# are owned by) as the sole operator, and point the deployed helpers at it via the AI_TOOLS_OPERATOR_CONF test hook --
# the operator-identity counterpart to AI_TOOLS_ALLOWLIST, carrying the same root-only-injection rationale. Home
# and group are derived from the name at runtime (getent/id), so only the OPERATORS list is written. Exported so a child
# helper inherits it.
mk_operator() {
    printf 'OPERATORS="%s"\n' "${PROJECTS_USER}" > "${TESTDIR}/operator.conf"
    export AI_TOOLS_OPERATOR_CONF="${TESTDIR}/operator.conf"
}

# mk_operator_conf <path> <operator>... : write an operator.conf fixture at <path> for a test that drives the CLI
# through its bootstrap gate: OPERATORS names the operators given, and AI_TOOLS_AGENTS names every installed agent this
# host has provisioned (its stable launcher link exists), read through the deployed resolver, so the gate passes
# on whichever agent the host runs and the test names none. No agent ships enabled, so a fixture carrying OPERATORS
# alone reads as no agent and the gate refuses every command behind it; and the key is honoured only in a trusted file,
# so the fixture is left root-owned 0644 (best-effort unprivileged) -- call it AFTER a chown of the tree it sits in.
# mk_operator stays the helpers' fixture: the root helpers resolve an owner and do not read the gate.
mk_operator_conf() {
    local path="$1"; shift
    local lib=/usr/local/lib/ai-tools/providers.lib.sh launcher_dir="${AI_TOOLS_LAUNCHER_DIR:-/opt/ai-tools/bin}"
    local agents="" name launcher
    if [[ -r "${lib}" ]]; then
        while IFS=$'\t' read -r name _ launcher; do
            [[ -n "${name}" && -n "${launcher}" && -L "${launcher_dir}/${launcher}" ]] || continue
            agents+="${agents:+ }agent-${name}"
        done < <(bash -c 'source "$1" 2>/dev/null && ai_tools_providers__list_installed_agents 2>/dev/null' _ "${lib}")
    fi
    printf 'OPERATORS="%s"\nAI_TOOLS_AGENTS="%s"\n' "$*" "${agents}" > "${path}"
    chown root:root "${path}" 2>/dev/null || true
    chmod 0644 "${path}"
}

# finish: print the per-file summary and exit non-zero if anything failed (so a runner can aggregate by exit status).
finish() {
    printf '\n%s\n  %d passed, %d failed, %d skipped\n' \
        "──────────────────────────────────────────" "${_pass}" "${_fail}" "${_skip}"
    [[ "${_fail}" -eq 0 ]]
}
