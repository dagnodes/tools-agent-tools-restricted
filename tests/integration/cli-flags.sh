#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/integration/cli-flags.sh
# Every ai-tools command and every option ai-tools(1) documents, asserted by what it ACHIEVES and never by what it
# prints. Each row drives the deployed CLI as the projects user against fixtures it owns and reads one of three
# channels: the root-helper call the CLI made (recorded by the `sudo` shim in tests/lib/cli-stubs.sh,
# which does not elevate the CLI), the registry or filesystem state it left (the fixture allowlist read
# through the deployed conf.lib.sh, a fixture gitconfig, a directory, a branch tip in a fixture remote), or its exit
# status -- for a refusal, paired with an empty call log, which is also the rule that a refused command does not reach
# sudo first.
#
# No row spells a command: each names a key that tests/lib/cli-spelling.sh turns into today's tokens. The conversion
# to the resource grammar (.claude/rules/cli-grammar.rule.md) edits that table alone, and this file green
# before and after it is the proof that every option still does what it did. The closing check extracts the options
# the man page documents and fails on any without a row here, so the coverage is measured rather than promised.
#
# The CLI keeps the option spelling of each command beside the collection form, so the rows run once per spelling,
# on fresh fixtures, with AI_TOOLS_CLI_SPELLING selecting which one the table fills (`collection`, then `option`;
# the variable set in the environment names the spellings to run instead). Every row asserts the same effect in each
# spelling, which is the proof that a kept spelling runs as the command it spells; one row per spelling asserts
# the notice the option spelling prints, and one drives `-g`, which is an option spelling in either form.
#
# Prompts: every run is under `setsid -w`, so each prompt takes its non-interactive default. A default-NO prompt
# therefore declines, which is what makes `--yes` observable -- the row without it does not record a helper call,
# the row with it records the call. A default-YES prompt proceeds, so a `--yes` on such a command (the clone's create
# confirm) is asserted as accepted, its effect being unobservable without a terminal. One removal verb decides its kind
# from the path, so its rows drive a project in place under ai-tools.projects.remove.inplace and a clone under
# ai-tools.projects.remove.clone.
#
# Trace mode: with AI_TOOLS_CLI_FLAGS_TRACE=<file> the run also RECORDS every outcome, so a diff of two traces reports
# every difference between two builds, including one no row names. The file opens with a surface digest read
# from the CLI source -- per command key, the option arms its parser accepts and the gating tables that list it, plus
# any dispatch arm no key maps to -- so a command that gained an option, a gate, or a sibling shows without a row
# for it. Every driven row then appends its key-form label, exit status, the full call log, and a digest
# of the registries and the fixture tree (types, modes, paths). Fixture paths and account names are replaced by tokens,
# so the two traces to compare are the one from `develop` and the one from the conversion branch, each recorded
# on the same host after `install.sh` deployed that tree (the rows drive the installed binary; the digest reads
# the checkout when one is present). One trace is written per spelling, at `<file>.collection` and `<file>.option`,
# and each compares with the `develop` trace on its own.
#
# Needs: root (runuser), a provisioned host (the CLI's bootstrap gate), an exec-capable fixture directory (/tmp is
# noexec on a hardened host, so the fixtures fall back beside the projects user's home), and the `nobody` account
# as the enrolled `--for` target.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/cli-spelling.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/cli-stubs.sh"
require_root
# The umask is process state the CLI inherits through runuser (whose PAM stack does not run pam_umask), so this file
# decides it rather than the host: the rows and the trace run under 022, which makes a trace comparable across hosts,
# and the umask independence section re-runs the rows a umask could change under the stricter values a hardened host
# sets. Nothing on the host is changed by it -- a umask is per process and dies with this shell.
umask 022

readonly CLI="/usr/local/bin/ai-tools"
readonly CONF_LIB="/usr/local/lib/ai-tools/conf.lib.sh"
readonly FOR_USER="nobody"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPELLING="$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/cli-spelling.sh"
# The CLI source the surface digest and the coverage check read: the checkout when there is one, the installed script
# otherwise (it is a plain bash file).
CLI_SRC="${ROOT}/src/usr/local/bin/ai-tools.sh"; [[ -r "${CLI_SRC}" ]] || CLI_SRC="${CLI}"
TRACE_BASE="${AI_TOOLS_CLI_FLAGS_TRACE:-}"; TRACE=""

section "ai-tools: every command and option, by effect (integration)"

if [[ ! -x "${CLI}" ]]; then skip "cli flags" "not installed at ${CLI}"; finish; exit; fi
# Every gated row would refuse at the CLI's bootstrap gate where the harness's provisioned_agent read fails.
if ! provisioned_agent; then skip_unprovisioned "cli flags"; finish; exit; fi
if [[ ! -r "${CONF_LIB}" ]]; then skip "cli flags" "no ${CONF_LIB} to read registry state with"; finish; exit; fi
if ! command -v runuser >/dev/null 2>&1; then skip "cli flags" "runuser unavailable"; finish; exit; fi
if ! getent passwd "${FOR_USER}" >/dev/null 2>&1; then skip "cli flags" "no ${FOR_USER} account for the --for rows"; finish; exit; fi
if ! getent group "${SANDBOX_GROUP}" >/dev/null 2>&1; then skip "cli flags" "no ${SANDBOX_GROUP} group"; finish; exit; fi
# shellcheck source=../../src/usr/local/lib/ai-tools/conf.lib.sh
source /usr/local/lib/ai-tools/conf.lib.sh

# exec_capable <dir>: succeed when a file created in <dir> can be run from it (the shim and the stubs are executed,
# so /tmp's noexec would fail every row for a reason that is not the CLI's).
exec_capable() {
    local probe="$1/.exec-probe.$$" ok=1
    printf '#!/bin/sh\nexit 0\n' > "${probe}" 2>/dev/null || return 1
    chmod 0700 "${probe}"
    "${probe}" >/dev/null 2>&1 && ok=0
    rm -f "${probe}"
    return "${ok}"
}

# make_fixtures: a fresh testdir and every fixture in it, built once per spelling so no row meets what the other
# spelling's rows left. The names are globals the drivers, the readers and the rows read; mktestdir registers each
# testdir for teardown.
make_fixtures() {
    mktestdir
    R="${TESTDIR}"
    if ! exec_capable "${R}"; then
        mk_fixture_dir R "${PROJECTS_HOME}" cli-flags
    fi
    if ! exec_capable "${R}"; then
        skip "cli flags" "no exec-capable directory for the fixtures (${R})"; finish; exit
    fi
    chmod 0755 "${R}"

    # ── Fixtures ─────────────────────────────────────────────────────────────────────
    FOR_GROUP="$(id -gn "${FOR_USER}")"
    AL="${R}/allowlist"; FOR_AL="${R}/for-allowlist"; GC="${R}/gitconfig"; CONF="${R}/operator.conf"
    SBROOT="${R}/sandbox-projects"
    # Every directory the CLI itself names -- a clone takes its source's basename or `--dir` -- is named
    # by the harness's fixture rule, so a clone that ever lands outside the fixture clone area (an installed CLI
    # ignoring the override) reads as this suite's residue and the sweep finds it. Generated once, so the trace
    # normaliser can replace each with a fixed
    # token.
    N_SRC="$(ai_test_name src)"; N_C2="$(ai_test_name c2)"; N_C3="$(ai_test_name c3)"
    N_C4="$(ai_test_name c4)"; N_C5="$(ai_test_name c5)"
    N_OPEN_ROOT="$(ai_test_name opening-root)"; N_OPEN_ENTRY="$(ai_test_name opening-entry)"
    N_OPEN_AREA="$(ai_test_name opening-area)"; N_OPEN_GROUP="$(ai_test_name opening-group)"
    declare -gA N_CL=([077]="$(ai_test_name clone-077)" [027]="$(ai_test_name clone-027)" [002]="$(ai_test_name clone-002)")
    SRC="${R}/${N_SRC}"
    mk_operator_conf "${CONF}" "${PROJECTS_USER}" "${FOR_USER}"
    printf '%s\n' "${REG_MARKER}" > "${AL}"; printf '%s\n' "${REG_MARKER}" > "${FOR_AL}"; : > "${GC}"
    mkdir -p "${SBROOT}"
    for d in pa pb pc pd pe pf pg psd psu plain unreg parent/p1 parent/p2 hold/inner for1 for2; do
        mkdir -p "${R}/${d}"; printf '# %s\n' "${d}" > "${R}/${d}/README.md"
    done
    mkdir -p "${R}/unreg/node_modules/dep"; : > "${R}/unreg/node_modules/dep/index.js"

    # A source repository with a bare origin, for the clone rows. Signing is off: a host whose git config signs commits
    # would wait on a pinentry the run cannot answer.
    git_q() { git -c user.name=cli-flags -c user.email=cli-flags@example.invalid -c init.defaultBranch=main -c commit.gpgsign=false "$@" >/dev/null 2>&1; }
    git_q init --bare "${R}/remote.git"
    git_q init "${SRC}"
    printf '# src\n' > "${SRC}/README.md"
    git_q -C "${SRC}" add README.md
    git_q -C "${SRC}" commit -m "first"
    git_q -C "${SRC}" branch base2
    git_q -C "${SRC}" commit --allow-empty -m "second on main"
    git_q -C "${SRC}" checkout base2
    git_q -C "${SRC}" commit --allow-empty -m "second on base2"
    git_q -C "${SRC}" checkout main
    git_q -C "${SRC}" remote add origin "${R}/remote.git"
    git_q -C "${SRC}" push origin main base2

    cli_stubs_install "${R}"
    # The `--for` target holds both facts of an operator: OPERATORS (the fixture conf) and ai-ops (the id shim).
    cli_stub_ai_ops "${FOR_USER}"
    # Explicit modes: the suite runs under sudo, and a root umask of 077 would leave every fixture owner-only --
    # readable by the projects user where it owns them, and closed to it where the `--for` target does, which is
    # where the claim's secret scan then fails to enter the tree.
    chmod -R u+rwX,go+rX "${R}"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}"
    # The operator.conf fixture stays root's: the gate honours its AI_TOOLS_AGENTS line in a trusted file alone.
    chown root:root "${CONF}"
    # The `--for` target must own the tree a claim for it acts on (the claim's owner rule).
    chown -R "${FOR_USER}:${FOR_GROUP}" "${R}/for1" "${R}/for2"
    # An unregistered tree carrying the ai-tools fingerprint: the sandbox group.
    chgrp -R "${SANDBOX_GROUP}" "${R}/unreg"
}

# ── Drivers and readers ───────────────────────────────────────────────────────────
# run_in <cwd> <args...>: the deployed CLI as the projects user, shim first on PATH, every registry pointed
# at a fixture, under setsid so no prompt can block. Output captured with stderr, or with stderr written to the file
# RUN_STDERR names when it is set; RUN_EXTRA_ENV adds NAME=value pairs to the environment; RUN_CLI runs another copy
# of the CLI in its place. The inner shell expands $1 and $@ itself, which is why they sit in single quotes.
# With RUN_TTY_ANSWERS set the CLI runs under script(1) instead, on a pseudo-terminal fed that text, for the one
# question no flag pre-answers: confirm reads /dev/tty, which script makes the controlling terminal and holds
# the answers on until they are read (the shape unit/msg.sh drives its menus through). Bounded, since a question
# the answers do not reach would wait on the terminal.
# shellcheck disable=SC2016
RUN_EXTRA_ENV=()
run_in() {
    local cwd="$1"; shift
    local -a command=(runuser -u "${PROJECTS_USER}" -- env HOME="${PROJECTS_HOME}"
        PATH="${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin"
        AI_TOOLS_OPERATOR_CONF="${CONF}" AI_TOOLS_ALLOWLIST="${AL}" AI_TOOLS_GITCONFIG="${GC}"
        AI_TOOLS_SANDBOX_ROOT="${SBROOT}" "${RUN_EXTRA_ENV[@]}")
    if [[ -n "${RUN_TTY_ANSWERS:-}" ]]; then
        command+=(bash -c 'cd "$1" && exec script -qec "$2" /dev/null' _ "${cwd}" "$(printf '%q ' "${RUN_CLI:-${CLI}}" "$@")")
        printf '%b' "${RUN_TTY_ANSWERS}" | timeout 120 "${command[@]}" 2>&1
        return
    fi
    command+=(bash -c 'cd "$1" && shift && exec setsid -w "$@"' _ "${cwd}" "${RUN_CLI:-${CLI}}" "$@")
    if [[ -n "${RUN_STDERR:-}" ]]; then
        "${command[@]}" 2>"${RUN_STDERR}"
    else
        "${command[@]}" 2>&1
    fi
}
# cli <key> [args...] / cli_in <cwd> <key> [args...]: the command named by its spelling key. cli_flag_first <key>
# <flag...>: the flags AHEAD of the command, the other order --for accepts.
cli()    { local key="$1"; shift; cli_cmd "${key}" || return 2; run_in "${R}" "${CLI_ARGV[@]}" "$@"; }
# cli_stdout <key> <args...>: cli with stderr kept apart in ${R}/.stderr, so `out` holds stdout alone -- for the rows
# asserting what a command writes to stdout. Every other row reads the two streams merged.
cli_stdout() {
    local key="$1"; shift; cli_cmd "${key}" || return 2
    RUN_STDERR="${R}/.stderr" run_in "${R}" "${CLI_ARGV[@]}" "$@"
}
cli_in() { local cwd="$1" key="$2"; shift 2; cli_cmd "${key}" || return 2; run_in "${cwd}" "${CLI_ARGV[@]}" "$@"; }
# cli_tty <answers> <key> <args...>: cli on a pseudo-terminal, <answers> typed at its questions.
cli_tty() { local answers="$1" key="$2"; shift 2; cli_cmd "${key}" || return 2; RUN_TTY_ANSWERS="${answers}" run_in "${R}" "${CLI_ARGV[@]}" "$@"; }
cli_flag_first() { local key="$1"; shift; cli_cmd "${key}" || return 2; run_in "${R}" "$@" "${CLI_ARGV[@]}"; }
# cli_for_first <key> [args...]: `--for` and the target ahead of the command, the command's own arguments after it.
cli_for_first() { local key="$1"; shift; cli_cmd "${key}" || return 2; run_in "${R}" "$(f for)" "${FOR_USER}" "${CLI_ARGV[@]}" "$@"; }
f() { cli_flag "$1"; }

# seed and seed_for write a registry in the format this release reads: the marker, then one line per argument.
readonly REG_MARKER="# ai-tools-project-registry-format: 1.0"
seed()     { printf '%s\n' "${REG_MARKER}" "$@" > "${AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${AL}"; cli_stub_reset; }
seed_for() { printf '%s\n' "${REG_MARKER}" "$@" > "${FOR_AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${FOR_AL}"; }
seed_gc()  { : > "${GC}"; local p; for p in "$@"; do git config --file "${GC}" --add safe.directory "${p}"; done; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${GC}"; }
st()       { ai_tools_conf__read_allowlist_state "${AL}" "$1"; }
st_for()   { ai_tools_conf__read_allowlist_state "${FOR_AL}" "$1"; }
gc_has()   { grep -qxF -- "$1" <<<"$(git config --file "${GC}" --get-all safe.directory 2>/dev/null)"; }
gc_lacks() { ! gc_has "$1"; }
sha()      { sha256sum "$1" | cut -c1-64; }
# gitr: a git READ made by root on a repository the projects user owns, which git otherwise refuses as dubious
# ownership.
gitr()     { git -c safe.directory='*' "$@"; }
remote_tip() { gitr -C "${R}/remote.git" rev-parse --verify --quiet "refs/heads/$1" 2>/dev/null; }

# expect <desc> <command...>: PASS when the command succeeds; FAIL naming the tail of the last CLI output, which is
# where a refusal or a die() lands.
out=""; rc=0
expect() {
    local desc="$1"; shift
    if "$@"; then pass "${desc}"
    else fail "${desc} (rc=${rc}): $(awk 'NF' <<<"${out}" | tail -n 3 | tr '\n' '~')"
    fi
}

# ── Trace ─────────────────────────────────────────────────────────────────────────
# norm: fixture paths and account names as tokens, so a trace compares across hosts and runs.
norm() {
    sed -e "s#${R}#\$R#g" -e "s#\\b${PROJECTS_USER}\\b#\$OP#g" -e "s#\\b${FOR_USER}\\b#\$FOR#g" \
        -e "s#\\b${PROJECTS_GROUP}\\b#\$OPGRP#g" -e "s#\\b${FOR_GROUP}\\b#\$FORGRP#g" \
        -e "s#\\b${SANDBOX_GROUP}\\b#\$SBGRP#g" \
        -e "s#${N_SRC}#\$SRC#g" -e "s#${N_C2}#\$C2#g" -e "s#${N_C3}#\$C3#g" -e "s#${N_C4}#\$C4#g" \
        -e "s#${N_C5}#\$C5#g" -e "s#${N_CL[077]}#\$CL077#g" -e "s#${N_CL[027]}#\$CL027#g" -e "s#${N_CL[002]}#\$CL002#g" \
        -e "s#${N_OPEN_ROOT}#\$OPENROOT#g" -e "s#${N_OPEN_ENTRY}#\$OPENENTRY#g" -e "s#${N_OPEN_AREA}#\$OPENAREA#g" \
        -e "s#${N_OPEN_GROUP}#\$OPENGROUP#g"
}
# state_digest: the registries and the fixture tree (type, mode, path), less the shim, the log and git's internals,
# hashed. Commit ids and times are left out, since they differ per run.
state_digest() {
    { norm < "${AL}"; printf -- '--\n'; norm < "${FOR_AL}"; printf -- '--\n'; norm < "${GC}"; printf -- '--\n'
      ( cd "${R}" && find . -mindepth 1 -maxdepth 3 -not -path './stub*' -not -path './sudo-calls.log' \
            -not -path '*.git/*' \( -type d -o -type f \) -printf '%y %m %p\n' | norm | sort ); } \
        | sha256sum | cut -c1-12
}
trace_seq=0
# trace_row <label>: one line per driven row -- the label in key form, the exit status, every helper call recorded
# so far, and the state digest.
trace_row() {
    [[ -n "${TRACE}" ]] || return 0
    trace_seq=$(( trace_seq + 1 ))
    local calls; calls="$(norm < "${CLI_STUB_LOG}" | tr '\t' ' ' | paste -sd ';' -)"
    printf 'row %03d %s rc=%s calls=[%s] state=%s\n' "${trace_seq}" "$(norm <<<"$1")" "${rc}" "${calls}" "$(state_digest)" >> "${TRACE}"
}
# fn_defined <name>: the CLI source defines a function of that name.
fn_defined() { grep -qE "^$1\(\) \{" "${CLI_SRC}"; }
# arm_body <start-regex> <token>: the body of the first `case` arm after <start-regex> whose alternatives include
# <token>, or an empty result. Reads the flat dispatch and a nested `<noun>_dispatch` function alike, which is
# how the two command surfaces this project has are
# shaped.
arm_body() {
    awk -v start="$1" -v tok="$2" '
        $0 ~ start { on=1; next }
        on && /^}/ { exit }
        on && match($0, /^[ \t]*[^)#]*\)/) {
            arms=substr($0, RSTART, RLENGTH); rest=substr($0, RLENGTH+1)
            gsub(/^[ \t]+|\)$/, "", arms); n=split(arms, a, "|")
            for (i=1; i<=n; i++) { gsub(/"/, "", a[i]); if (a[i]==tok) { print rest; exit } }
        }' "${CLI_SRC}"
}
# first_defined_fn <body>: the first identifier in an arm body that the source defines.
first_defined_fn() {
    local w
    while read -r w; do
        if fn_defined "${w}"; then printf '%s' "${w}"; return 0; fi
    done < <(grep -oE '[a-z_]+' <<<"$1")
    return 0
}
# key_function <token...>: the function the dispatch reaches for a command's tokens.
key_function() {
    local fn
    fn="$(first_defined_fn "$(arm_body '^# ── Dispatch' "$1")")"
    if [[ "${fn}" == *_dispatch && -n "${2:-}" ]]; then
        fn="$(first_defined_fn "$(arm_body "^${fn}\\(\\) \\{" "$2")")"
    fi
    printf '%s' "${fn}"
}
# fn_options <function>: the option tokens that function's own parser arms accept, sorted. An alternative is kept
# only in option shape, which drops a heredoc or prose line that happens to end in a parenthesis, and the catch-alls
# (`-*`, `--`, `*`).
fn_options() {
    awk -v fn="$1" '
        $0 ~ ("^" fn "\\(\\) \\{") { on=1; next }
        on && /^}/ { exit }
        on && match($0, /^[ \t]*-[^)#]*\)/) {
            arms=substr($0, RSTART, RLENGTH); gsub(/^[ \t]+|\)$/, "", arms); n=split(arms, a, "|")
            for (i=1; i<=n; i++) if (a[i] ~ /^--?[A-Za-z][A-Za-z-]*(=\*)?$/) print a[i]
        }' "${CLI_SRC}" | sort -u
}
# table_lists <TABLE> <command>: the gating table names the command (one token or a spaced path).
table_lists() {
    grep -qwF -- "$2" <<<"$(sed -n "/^readonly $1=(/,/)/p" "${CLI_SRC}" | tr -d '"')"
}
# trace_surface: the header of a trace -- one line per command key with the options its parser accepts and the gates
# that list it, then the dispatch arms without a key.
trace_surface() {
    [[ -n "${TRACE}" ]] || return 0
    : > "${TRACE}"
    printf '# ai-tools cli-flags trace\n' >> "${TRACE}"
    local key fn opts gates cmd t mapped=""
    while read -r key; do
        # The digest reads the dispatch, which the collection spelling names, whichever spelling the rows run in.
        AI_TOOLS_CLI_SPELLING=collection cli_cmd "${key}" || continue
        cmd="${CLI_ARGV[*]}"; mapped="${mapped} ${CLI_ARGV[0]}"
        fn="$(key_function "${CLI_ARGV[@]}")"
        opts="$( [[ -n "${fn}" ]] && fn_options "${fn}" | paste -sd, - )" || true
        gates=""
        for t in OPERATOR_VERBS ROOT_ALLOWED_VERBS BOOTSTRAP_EXEMPT_VERBS FOR_ALLOWED_VERBS; do
            table_lists "${t}" "${cmd}" && gates="${gates}${gates:+,}${t%_VERBS}"
        done
        printf 'surface %s options=%s gates=%s\n' "${key}" "${opts:-none}" "${gates:-none}" >> "${TRACE}"
    done < <(sed -n '/^cli_cmd() {/,/^}/p' "${SPELLING}" | grep -oE '^[ \t]+[a-z][a-z.-]*\)' | tr -d ' \t)')
    # Top-level dispatch arms none of whose alternatives is a key's first token; the catch-all that answers an unknown
    # command is not one.
    local unmapped
    unmapped="$(awk '/^# ── Dispatch/ { on=1; next } on && /^esac/ { exit }
                     on && match($0, /^[ \t]*[^)#]*\)/) { a=substr($0, RSTART, RLENGTH); gsub(/^[ \t]+|\)$/, "", a); if (a != "*") print a }' "${CLI_SRC}" \
               | while IFS= read -r arms; do
                     hit=false
                     for t in ${arms//|/ }; do t="${t//\"/}"; [[ " ${mapped} " == *" ${t} "* ]] && hit=true; done
                     ${hit} || printf '%s\n' "${arms}"
                 done | paste -sd' ' -)"
    printf 'surface-unmapped %s\n' "${unmapped:-none}" >> "${TRACE}"
}

# drive <command...>: run one row, keep its output and status, and trace it under a key-form label --
# what `cli`/`cli_in`/`cli_flag_first` were given, which does not carry a spelling.
drive() {
    local label
    case "$1" in
        cli)            label="${*:2}" ;;
        cli_in)         label="in $2: ${*:3}" ;;
        cli_tty)        label="tty ${*:3}" ;;
        cli_flag_first) label="flag-first ${*:2}" ;;
        cli_for_first)  label="for-first ${*:2}" ;;
        cli_stdout)     label="stdout-only ${*:2}" ;;
        *)              label="$*" ;;
    esac
    out="$("$@")" && rc=0 || rc=$?
    trace_row "${label}"
}
rc_is()   { [[ "${rc}" -eq "$1" ]]; }
# The record-stream readers, over a row driven through cli_stdout. out_is_empty: stdout is exactly empty.
# out_is_records: stdout is the header ai-tools-records(5) states, then at least one row, every row eleven tab-separated
# fields with a severity from the page's set. out_has_row <finding>: some row carries <finding>. err_has <text>:
# the stderr the row kept apart holds <text>.
readonly RECORD_HEADER=$'observed-at\toccurred-at\tcode\trecord-id\tseverity\tfinding\tsubject-type\toperator\titem\tsubject\tdetail'
out_is_empty() { [[ -z "${out}" ]]; }
out_is_records() {
    [[ "${out%%$'\n'*}" == "${RECORD_HEADER}" ]] || return 1
    awk -F'\t' 'NR > 1 { rows++; if (NF != 11 || $5 !~ /^(ok|info|attention|unreadable)$/) bad = 1 }
                 END { exit (bad || rows < 1) }' <<< "${out}"
}
out_has_row() { awk -F'\t' -v f="$1" 'NR > 1 && $6 == f { found = 1 } END { exit !found }' <<< "${out}"; }
# out_has_finding_item <finding> <item>: a row with that finding whose item column (the ninth, ai-tools-records(5)) is
# <item>.
out_has_finding_item() {
    awk -F'\t' -v f="$1" -v i="$2" 'NR > 1 && $6 == f && $9 == i { found = 1 } END { exit !found }' <<< "${out}"
}
err_has() { grep -qF -- "$1" "${R}/.stderr"; }
# out_has_text <text>: the row's captured output holds <text>.
out_has_text() { grep -qF -- "$1" <<< "${out}"; }
out_lacks_text() { ! out_has_text "$1"; }
# out_has_line <line>: one line of the row's captured output is <line> whole -- a message code, a printed command.
out_has_line() { grep -qxF -- "$1" <<< "${out}"; }
# out_line_has_text <a> <b>: one line of the output carries both texts.
out_line_has_text() { grep -qF -- "$2" <<<"$(grep -F -- "$1" <<<"${out}")"; }
rc_not0() { [[ "${rc}" -ne 0 ]]; }
# quiet_rc <n> / quiet_refusal: the exit status AND an empty call log -- a refusal that did not reach a helper, which is
# the ordering rule that a refused command does not prompt for sudo first.
quiet_rc()      { [[ "${rc}" -eq "$1" ]] && cli_log_empty; }
cli_log_lacks() { ! cli_called "$@"; }
quiet_refusal() { [[ "${rc}" -ne 0 ]] && cli_log_empty; }
# quiet_report <rc>...: a report that RAN and reached no helper. A report closes at one of the statuses
# ai-tools-records(5) gives every report -- 0, 4 with findings, 5 with a reading it could not make -- and which of them
# depends on the host, so the status is one of a set rather than fixed. The set is what separates a report
# from a command that never started, which leaves the same empty call log.
quiet_report()  {
    local allowed
    for allowed in "$@"; do
        [[ "${rc}" -eq "${allowed}" ]] && { cli_log_empty; return; }
    done
    return 1
}
st_is()   { [[ "$(st "$1")" == "$2" ]]; }
st_for_is() { [[ "$(st_for "$1")" == "$2" ]]; }
not_called() { ! cli_called "$1"; }
# before <helper> <ere> <helper> <ere>: both calls recorded, the first ahead of the second.
before() {
    local a b; a="$(cli_call_index "$1" "$2")"; b="$(cli_call_index "$3" "$4")"
    [[ -n "${a}" && -n "${b}" && "${a}" -lt "${b}" ]]
}
T=$'\t'

# drive_rows <spelling>: every row, against the fixtures make_fixtures built, in the spelling cli_cmd is set to.
drive_rows() {
    local spelling="$1"
    trace_surface

    # ── A. Reads, help, and the incident rung ─────────────────────────────────────────
    section "reports, ai-tools.help, ai-tools.version, ai-tools.stop, ai-tools.audit"
    seed "@ ${R}/pa"
    drive cli ai-tools.help;               expect "help exits 0 with no helper call"            rc_is 0
    expect "help reaches no helper" cli_log_empty
    drive run_in "${R}";          expect "the bare invocation exits 0"                  rc_is 0
    # The version is substituted at install from the RPM version-release, which carries a dash, so the row pins
    # the line's shape -- the name and one whitespace-free token -- rather than a version grammar. The token
    # may not open with a dash: the option spelling prints `ai-tools --version` in its notice, which is not the version
    # line.
    drive cli ai-tools.version;            expect "version exits 0 and prints the version line" test "${rc}" -eq 0 -a "$(grep -cE '^ai-tools [^-[:space:]][^[:space:]]*$' <<<"${out}")" -eq 1
    expect "version reaches no helper" cli_log_empty
    drive cli ai-tools.projects.list;      expect "the project listing exits 0"                 rc_is 0
    expect "the listing reaches no helper" cli_log_empty
    # The one row that reads the spelling: an option spelling runs its command with the exit status unchanged and prints
    # the notice naming the preferred form, which the collection spelling does not print.
    if [[ "${spelling}" == option ]]; then
        assert_msg MSG-W3W8 "${out}" "the option spelling runs the listing and notices the preferred form"
    else
        expect "the collection spelling prints no spelling notice" test "$(grep -cxF MSG-W3W8 <<<"${out}")" -eq 0
    fi
    # Both reports are asserted to have RUN as well as to have reached no helper. An empty call log is also what a row
    # whose command never started leaves behind, so on its own it passes for the wrong reason -- which is how a key this
    # table no longer holds reads as a green row. `status` exits 4 to report findings on this host and 5 for a reading
    # it could not make, so the assertion is on the statuses a report can close with.
    drive cli ai-tools.status;    expect "the host report runs and reaches no helper"     quiet_report 0 4 5
    drive cli ai-tools.providers; expect "the provider report runs and reaches no helper" quiet_report 0
    # A report does not take any argument, and one given is refused rather than ignored. The bare `providers` reads
    # a second word as its verb, so its refusal is the unknown-command one in the collection spelling and the parser's
    # in the option spelling; the row asserts the refusal and the empty call log, which the two share.
    drive cli ai-tools.projects.list "${R}/pa"; expect "projects list refuses an argument with exit 2, no helper" quiet_rc 2
    drive cli ai-tools.status "${R}/pa";        expect "status refuses an argument with exit 2, no helper"        quiet_rc 2
    drive cli ai-tools.providers "${R}/pa";     expect "providers refuses an argument, no helper"                 quiet_refusal

    cli_stub_reset
    drive cli ai-tools.stop;               expect "stop calls the stop helper with no argument" test "$(cli_call_count ai-tools-stop)" -eq 1 -a -z "$(cli_calls ai-tools-stop)"
    for k in all dry-run yes yes.short force; do
        cli_stub_reset; drive cli ai-tools.stop "$(f "${k}")"
        expect "stop passes $(f "${k}") through to the helper" cli_called ai-tools-stop "^$(f "${k}")$"
    done
    cli_stub_reset; drive cli ai-tools.stop -n
    expect "stop has no -n short form (it is kept free for a --no)"   quiet_rc 2
    cli_stub_reset; drive cli ai-tools.stop "${R}/pa"
    expect "stop refuses a path with exit 2"                          rc_is 2
    expect "stop's refused path reaches no helper"                    cli_log_empty
    cli_stub_reset; drive cli ai-tools.stop --bogus
    expect "stop refuses an unknown option with exit 2, no helper"    quiet_rc 2

    cli_stub_reset; drive cli ai-tools.audit
    expect "audit calls the audit helper"                             cli_called ai-tools-audit
    cli_stub_reset; drive cli ai-tools.audit "$(f since)" "2 days ago"
    expect "audit passes --since and its value through verbatim"      cli_called ai-tools-audit "^$(f since)${T}2 days ago$"

    # ── B. Claim ─────────────────────────────────────────────────────────────────────
    section "ai-tools.projects.claim"
    seed "@ ${R}/pb"
    drive cli ai-tools.projects.claim "${R}/pa"
    expect "claim without --yes declines at the proceed prompt"       rc_not0
    expect "the declined claim registers nothing"                     st_is "${R}/pa" absent
    expect "the declined claim reaches no helper"                     cli_log_empty

    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pa"
    expect "claim --yes exits 0"                                      rc_is 0
    expect "claim --yes registers the project"                        st_is "${R}/pa" enabled
    expect "claim --yes scans for secrets in the project"             cli_called ai-tools-lockdown "^--gate${T}--${T}"
    expect "claim --yes registers safe.directory"                     cli_called ai-tools-safedir "^${R}/pa$"
    expect "claim --yes sets the group and setgid"                    cli_called ai-tools-setgid "^${R}/pa$"
    expect "claim --yes applies the ACL"                              cli_called ai-tools-setfacl "${R}/pa$"
    expect "a first claim's walk regroups every path"                 cli_log_lacks ai-tools-setfacl "--skip-drifted"
    expect "the safe.directory entry is on record"                    gc_has "${R}/pa"
    expect "the secret scan precedes every access-granting step"     before ai-tools-lockdown "^--gate${T}--${T}" ai-tools-setgid "."

    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes.short)" "${R}/pc"
    expect "claim -y is the short form of --yes"                      st_is "${R}/pc" enabled

    cli_stub_reset; drive cli_in "${R}/pd" ai-tools.projects.claim "$(f yes)"
    expect "claim without a path is a rejected command line"          rc_is 2
    expect "the pathless claim registers nothing"                     st_is "${R}/pd" absent
    cli_stub_reset; drive cli_in "${R}/pd" ai-tools.projects.claim "$(f yes)" .
    expect "claim . names the current directory"                      st_is "${R}/pd" enabled
    expect "the claim of . names that directory"                      cli_called ai-tools-safedir "^${R}/pd$"

    cli_stub_reset; cli_stub_secrets "${R}/pe/.env"; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pe"
    expect "a found secret is locked down before access is granted"  before ai-tools-lockdown "^--gate${T}--${T}" ai-tools-setgid "."
    expect "the secret gate is one helper call"                       test "$(cli_calls ai-tools-lockdown | wc -l)" = 1
    expect "the claim with a secret still registers the project"     st_is "${R}/pe" enabled
    # A declined lockdown (the helper's exit 6) fails the claim closed: no access granted, the new entry rolled back.
    cli_stub_reset; cli_stub_secrets "${R}/psd/.env"; cli_stub_decline_lockdown
    drive cli ai-tools.projects.claim "$(f yes)" "${R}/psd"
    expect "a declined secret lockdown stops the claim"               rc_not0
    expect "the declined claim grants no access"                      cli_log_lacks ai-tools-setgid
    expect "the declined claim rolls back its allowlist entry"        st_is "${R}/psd" absent
    cli_stub_reset

    # A safe.directory list git cannot read stops the claim ahead of its Review block: an error row and exit 5,
    # with no registry line written and no helper called. The same claim over the readable list is the control.
    local gc_saved; gc_saved="$(cat "${GC}")"
    printf '[safe\n' > "${GC}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${GC}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/psu"
    expect "a claim over a safe.directory list git cannot read exits 5" rc_is 5
    expect "that stop is read by its code"                            out_has_text MSG-S3F4
    expect "the stopped claim registers nothing"                      st_is "${R}/psu" absent
    expect "the stopped claim reaches no helper"                      cli_log_empty
    printf '%s\n' "${gc_saved}" > "${GC}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${GC}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/psu"
    expect "control: the same claim over the readable list exits 0"   rc_is 0
    expect "control: and registers the project"                       st_is "${R}/psu" enabled
    cli_stub_reset

    drive cli ai-tools.projects.claim --bogus "${R}/pa"
    expect "claim refuses an unknown option with exit 2, no helper"   quiet_rc 2
    cli_stub_reset; drive cli ai-tools.projects.claim "${R}/pa" "${R}/pb"
    expect "claim refuses two paths with exit 2, no helper"           quiet_rc 2

    # `--format tsv`: stdout carries the record stream and no page line. A first claim scans for no drift, so its stream
    # is empty and the page went to stderr.
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pf"
    expect "claim --format tsv exits 0 on a first claim"              rc_is 0
    expect "claim --format tsv registers the project"                 st_is "${R}/pf" enabled
    expect "claim --format tsv writes nothing to stdout on a first claim" out_is_empty
    expect "claim --format tsv writes its page to stderr"             err_has "Claim project"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f format)" json "${R}/pa"
    expect "claim refuses a --format other than tsv with exit 2"      quiet_rc 2
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)"
    expect "claim refuses --format without a value with exit 2"       quiet_rc 2
    expect "the refused --format writes nothing to stdout"            out_is_empty

    # mode_owner_is <path> <mode> <owner> : the fixture reads back at <mode> and <owner>, a control line of its own.
    mode_owner_is() { [[ "$(stat -c '%a %U' "$1" 2>/dev/null)" == "$2 $3" ]]; }
    # An owner-only project root: the claim helpers leave that mode as it is, so a first claim is refused ahead of its
    # first registry write and does not call a helper, beside a 750 control that claims; a listed project whose root is
    # then set to 700 is refused with its line kept, and the listing annotates its row without a cleanup entry for it.
    # Each chmod is read back, mode and owner, before the probe that follows it.
    mkdir -p "${R}/po"; printf '# po\n' > "${R}/po/README.md"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/po"; chmod 0700 "${R}/po"
    expect "control: the root is 700, held by ${PROJECTS_USER}"       mode_owner_is "${R}/po" 700 "${PROJECTS_USER}"
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/po"
    expect "a first claim of a 700 root exits 1"                      rc_is 1
    expect "the refusal is read by its code"                          err_has MSG-H6J3
    expect "the refused claim registers nothing"                      st_is "${R}/po" absent
    expect "the refused claim reaches no helper"                      cli_log_empty
    expect "the refused claim writes nothing to stdout"               out_is_empty
    chmod 0750 "${R}/po"
    expect "control: the root is 750, held by ${PROJECTS_USER}"       mode_owner_is "${R}/po" 750 "${PROJECTS_USER}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/po"
    expect "control: the same root at 750 is claimed"                 rc_is 0
    expect "control: and registered"                                  st_is "${R}/po" enabled
    chmod 0700 "${R}/po"
    expect "control: the root is 700, held by ${PROJECTS_USER}"       mode_owner_is "${R}/po" 700 "${PROJECTS_USER}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/po"
    expect "a re-claim of a listed project whose root is now 700 exits 1" rc_is 1
    expect "that refusal is read by its own code"                     out_has_text MSG-B5D2
    expect "the refused re-claim keeps the registry line"             st_is "${R}/po" enabled
    expect "the refused re-claim reaches no helper"                   cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.list
    expect "the listing over a 700 root exits 0"                      rc_is 0
    expect "the listing annotates the 700 root's row"                 out_line_has_text "${R}/po " "owner-only"
    AI_TOOLS_CLI_SPELLING=collection cli_cmd ai-tools.projects.claim || return 2
    expect "the listing offers no claim for the 700 root"             out_lacks_text "${CLI_ARGV[*]} ${R}/po"
    # At 750 the stubbed helpers left the group as it was, so the listing offers the claim: the control that the 700
    # row's missing claim is the cleanup the listing would otherwise print.
    chmod 0750 "${R}/po"
    expect "control: the root is 750, held by ${PROJECTS_USER}"       mode_owner_is "${R}/po" 750 "${PROJECTS_USER}"
    cli_stub_reset; drive cli ai-tools.projects.list
    expect "control: the listing does not annotate the row at 750"    test "$(grep -F "${R}/po " <<<"${out}" | grep -c 'owner-only')" -eq 0
    expect "control: the listing offers the claim for it at 750"      out_has_text "${CLI_ARGV[*]} ${R}/po"

    # ── B2. Claim: drift rows and exits ──────────────────────────────────────────────
    # A re-claim over a project already carrying the claim's group, setgid and default ACL, with one file moved
    # in (the projects user's own group, 640): the group scan finds it, no terminal declines the repair,
    # and the per-path check reads it not fixed. The fixture's root is left unlabelled, so the relabel is a pending step
    # the stub applies, and `--yes` answers the proceed prompt.
    section "ai-tools.projects.claim: drift rows and exits"
    claimed_fixture() {  # claimed_fixture <dir>: a project the claim has already applied its group and ACL to
        mkdir -p "$1"; printf '# fixture\n' > "$1/README.md"
        chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "$1"
        chmod 2770 "$1"; chmod 0660 "$1/README.md"
        setfacl -m "g:${SANDBOX_GROUP}:rwX" -d -m "g:${SANDBOX_GROUP}:rwX" "$1"
        : > "$1/moved-in.txt"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "$1/moved-in.txt"; chmod 0640 "$1/moved-in.txt"
    }
    claimed_fixture "${R}/ph"
    seed "@ ${R}/ph"; seed_gc "${R}/ph"
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/ph"
    expect "a declined group repair exits 4"                          rc_is 4
    expect "the stream is the header and whole rows"                  out_is_records
    expect "the stream carries the file as group-not-fixed"           out_has_row group-not-fixed
    expect "the page went to stderr"                                  err_has "Claim project"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/ph"
    expect "the same claim on the page exits 4"                       rc_is 4
    # The label step's statuses. A getenforce reporting SELinux enforcing makes the label a pending step on a claimed
    # tree with no other step pending; the stubbed relabel helper exits with each status the CLI reads. 0 applies it, 5
    # is a host with no label to apply and leaves the claim clean, and 1 and 6 leave the step pending at exit 1.
    local claim_selinux_on="${R}/selinux-on-bin"
    mkdir -p "${claim_selinux_on}"
    printf '#!/bin/sh\necho Enforcing\n' > "${claim_selinux_on}/getenforce"
    chmod 0755 "${claim_selinux_on}" "${claim_selinux_on}/getenforce"
    claimed_fixture "${R}/pl"; rm -f "${R}/pl/moved-in.txt"
    RUN_EXTRA_ENV=(PATH="${claim_selinux_on}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed "@ ${R}/pl"; seed_gc "${R}/pl"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
    expect "control: the label step reaches the relabel helper"       cli_called ai-tools-relabel "${R}/pl$"
    expect "control: the relabel helper exiting 0 leaves the claim at 0" rc_is 0
    cli_stub_reset; cli_stub_fail_status ai-tools-relabel 5
    drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
    expect "the relabel helper exiting 5 leaves the claim at 0"       rc_is 0
    expect "the claim names the label not applicable on this host"    out_has_text "SELinux label: not applicable on this host"
    local claim_status
    for claim_status in 1 6; do
        cli_stub_reset; cli_stub_fail_status ai-tools-relabel "${claim_status}"
        drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
        expect "the relabel helper exiting ${claim_status} leaves the label pending, exit 1" rc_is 1
        expect "the relabel helper exiting ${claim_status} is not read as not applicable" \
            out_lacks_text "not applicable on this host"
    done
    RUN_EXTRA_ENV=()
    # A secret-named path in a drift list is marked, read with the operator's patterns -- here a fixture set
    # through the classifier's own file override -- and a plain path beside it is not. A drift list is a re-claim's,
    # and the label rows above seeded the registry with pl alone, so ph is listed again first.
    seed "@ ${R}/ph"; seed_gc "${R}/ph"
    printf '*.pem\n' > "${R}/secret-patterns"; chmod 0644 "${R}/secret-patterns"
    : > "${R}/ph/deploy.pem"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/ph/deploy.pem"; chmod 0640 "${R}/ph/deploy.pem"
    RUN_EXTRA_ENV=(AI_TOOLS_SECRET_PATTERNS_FILE="${R}/secret-patterns")
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/ph"
    expect "a secret-named drift path is marked"                      out_has_text "deploy.pem [secret]"
    expect "a plain drift path beside it is not"                      out_lacks_text "moved-in.txt [secret]"
    RUN_EXTRA_ENV=(); rm -f "${R}/ph/deploy.pem"

    # A root step that fails outranks the rows: the safe.directory entry is missing, so its helper runs on every host,
    # and it exits 1; the claim exits 1 with the file still reported not fixed.
    seed_gc
    cli_stub_reset; cli_stub_fail ai-tools-safedir
    drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/ph"
    expect "a failed root step exits 1 over the drift left"           rc_is 1
    expect "the failed claim still writes its rows"                   out_has_row group-not-fixed
    cli_stub_reset; seed_gc "${R}/ph"

    # A declined group repair holds for the walk the claim runs for another step: here the `.git` share, which a run
    # without a terminal accepts by its default. The repository belongs to the projects user, so its git reads it.
    claimed_fixture "${R}/pj"
    git init -q "${R}/pj"; chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pj/.git"
    seed "@ ${R}/pj"; seed_gc "${R}/pj"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pj"
    expect "control: the re-claim lists the moved-in file as group drift" out_has_text "Interior drift: group and ACL"
    expect "the walk the .git share runs leaves the declined drift as it is" \
        cli_called ai-tools-setfacl "^--with-git${T}--skip-drifted${T}${R}/pj$"

    # A worktree's `.git` is a pointer file the walk grants, so one moved in with the projects user's own group is group
    # drift like the moved-in file: listed, and left as it is by the walk when the repair is declined. A file carrying
    # an earlier claim's entries makes the ACL step's walk the one that runs, since a pointer file has no `.git` tree
    # to share. The worktree is a real one, so the owner-side read finds the project its own toplevel.
    git init -q "${R}/pw-main"
    git -C "${R}/pw-main" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
        commit -q --allow-empty -m fixture
    git -C "${R}/pw-main" worktree add -q "${R}/pw"
    claimed_fixture "${R}/pw"; rm -f "${R}/pw/moved-in.txt"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pw-main"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pw/.git"; chmod 0640 "${R}/pw/.git"
    : > "${R}/pw/data"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${R}/pw/data"; chmod 0660 "${R}/pw/data"
    setfacl -m "u:${PROJECTS_USER}:rw-,g:${SANDBOX_GROUP}:rw-" "${R}/pw/data"
    seed "@ ${R}/pw"; seed_gc "${R}/pw"
    if [[ -f "${R}/pw/.git" ]]; then
        pass "control: the worktree fixture's .git is a pointer file"
    else
        fail "control: the worktree fixture has no .git pointer file -- the rows below are not evidence"
    fi
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pw"
    expect "the re-claim lists the worktree's .git pointer as group drift" \
        out_line_has_text group-not-fixed "${R}/pw/.git"
    expect "control: the earlier claim's entries make the ACL step's walk run" out_has_row narrow-acl-entries-not-fixed
    expect "the declined repair passes --skip-drifted to that walk"   cli_called ai-tools-setfacl "^--skip-drifted${T}${R}/pw$"
    # The same re-claim on a terminal answering yes to the group question: the walk runs without `--skip-drifted`,
    # after the secret gate, so the pointer takes the group and the project ACL.
    cli_stub_reset; drive cli_tty 'y\n' ai-tools.projects.claim "$(f yes)" "${R}/pw"
    expect "control: the terminal run lists the pointer"              out_has_text "${R}/pw/.git"
    expect "control: the terminal run asks the group question"        out_has_text "Move these 1 path(s) to group"
    expect "the accepted repair runs the walk without --skip-drifted" cli_called ai-tools-setfacl "^${R}/pw$"
    expect "the accepted repair takes the secret gate first"          before ai-tools-lockdown "^--gate${T}--${T}" ai-tools-setfacl "."

    # A project an earlier release claimed: one file carrying that release's entries, rw- for the operator
    # and the sandbox group. The re-claim lists it as a pending step under the proceed confirm, so a run
    # without a terminal declines before any helper, and `--yes` runs the ACL step's walk, which no other step of this
    # fixture calls for. The stubbed walk does not change the file, so the check after it reads the entries not fixed
    # and the claim exits 4. With the file carrying the walk's own entries the re-claim does not list a file
    # and does not walk.
    claimed_fixture "${R}/pn"; rm -f "${R}/pn/moved-in.txt"
    : > "${R}/pn/data"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${R}/pn/data"; chmod 0660 "${R}/pn/data"
    setfacl -m "u:${PROJECTS_USER}:rw-,g:${SANDBOX_GROUP}:rw-" "${R}/pn/data"
    seed "@ ${R}/pn"; seed_gc "${R}/pn"
    cli_stub_reset; drive cli ai-tools.projects.claim "${R}/pn"
    expect "the re-claim lists the earlier claim's entries"           out_has_text "ACL entries from an earlier claim"
    expect "without --yes and a terminal the entries step declines"   rc_not0
    expect "the declined entries step reaches no helper"              cli_log_empty
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pn"
    expect "--yes runs the ACL step's walk for the listed entries"   cli_called ai-tools-setfacl "${R}/pn$"
    expect "the entries step takes the secret gate"                   before ai-tools-lockdown "^--gate${T}--${T}" ai-tools-setfacl "."
    expect "the stubbed walk leaves the entries, read as not fixed"   out_has_row narrow-acl-entries-not-fixed
    expect "and the claim exits 4"                                    rc_is 4
    setfacl -n -m "u:${PROJECTS_USER}:rwx,g:${SANDBOX_GROUP}:rwx,m::rw-" "${R}/pn/data"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pn"
    expect "with the walk's entries the re-claim lists none"          out_lacks_text "ACL entries from an earlier claim"
    expect "and does not walk the tree"                               cli_log_lacks ai-tools-setfacl

    # A walk that fails to read part of the tree: a root-owned 0700 directory, which the projects user lacks search
    # permission on, makes the group walk write to stderr, which the claim reports as an `error` row and exit 5 rather
    # than as a complete scan of a smaller tree.
    claimed_fixture "${R}/pk"
    mkdir -p "${R}/pk/locked"; chown root:root "${R}/pk/locked"; chmod 0700 "${R}/pk/locked"
    seed "@ ${R}/pk"; seed_gc "${R}/pk"
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pk"
    expect "an unreadable directory in the tree exits 5"              rc_is 5
    expect "the unread walk is an error row"                          out_has_row error
    chmod 0755 "${R}/pk/locked"

    # A repository the projects user's git refuses: a `.git` root owns, the shape a `--for` claim reads a target-owned
    # repository in. The core.filemode reading cannot be made, so the claim writes an `error` row whose item names
    # the step and exits 5 rather than reading the step as not applicable.
    claimed_fixture "${R}/pm"; rm -f "${R}/pm/moved-in.txt"
    git init -q "${R}/pm"
    seed "@ ${R}/pm"; seed_gc "${R}/pm"
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pm"
    expect "a repository the operator's git refuses exits 5"          rc_is 5
    expect "the unread core.filemode step is an error row"            out_has_finding_item error filemode
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pm"
    expect "the page names the command that pins core.filemode"       out_has_text "config core.filemode true"
    # The same reading under a path holding a space: the printed command carries the path as one bash word, so it pastes
    # whole. The entry is quoted, the form the allowlist grammar reads a path with a space in.
    claimed_fixture "${R}/pm space"; rm -f "${R}/pm space/moved-in.txt"
    git init -q "${R}/pm space"
    seed "@ \"${R}/pm space\""; seed_gc "${R}/pm space"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pm space"
    expect "control: the claim of the spaced path reads core.filemode as unread" rc_is 5
    expect "the printed command quotes a path with a space"           out_has_text "git -C $(LC_ALL=C printf '%q' "${R}/pm space") config core.filemode true"

    # The unattended relabel: a root carrying the project type, so the label scan runs, with its own type other
    # than the one the policy gives its path, so it is drift. Without a terminal only `--yes` relabels,
    # and AI_TOOLS_ASSUME_YES does not, with or without it.
    claimed_fixture "${R}/pl"; rm -f "${R}/pl/moved-in.txt"
    seed "@ ${R}/pl"; seed_gc "${R}/pl"
    # The fixture's path needs a default label for the dry run to compare against: under /tmp the policy gives none.
    # getenforce and restorecon live in /usr/sbin, which run_in's PATH leaves out, so these rows add it: without it
    # the CLI reads the host as having no SELinux and never runs the label scan.
    if ! command -v restorecon >/dev/null 2>&1 || [[ "$(getenforce 2>/dev/null)" == Disabled ]] \
            || [[ "$(matchpathcon -n "${R}/pl" 2>/dev/null)" != *:*:*:* ]] \
            || ! chcon -t ai_tools_project_t "${R}/pl" 2>/dev/null; then
        skip "ai-tools.projects.claim unattended relabel" \
            "SELinux is disabled, ${R} has no default label, or chcon to ai_tools_project_t failed"
    else
        local sbin_path="${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin"
        RUN_EXTRA_ENV=(PATH="${sbin_path}")
        cli_stub_reset; drive cli ai-tools.projects.claim "${R}/pl"
        expect "the label scan saw the root's foreign type"           out_has_text "Interior drift: SELinux type"
        expect "no terminal, no --yes: the relabel is not run"        cli_log_lacks ai-tools-relabel
        expect "the unrelabelled root leaves exit 4"                  rc_is 4
        cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
        expect "no terminal, --yes: the relabel runs"                 cli_called ai-tools-relabel
        cli_stub_reset; RUN_EXTRA_ENV=(PATH="${sbin_path}" AI_TOOLS_ASSUME_YES=1)
        drive cli ai-tools.projects.claim "${R}/pl"
        expect "AI_TOOLS_ASSUME_YES without --yes: not run"           cli_log_lacks ai-tools-relabel
        expect "AI_TOOLS_ASSUME_YES without --yes still saw the drift" out_has_text "Interior drift: SELinux type"
        cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
        expect "AI_TOOLS_ASSUME_YES with --yes: the relabel runs"     cli_called ai-tools-relabel
        # A file on both lists: a foreign type and a foreign group. With the relabel not run, the group question
        # is not asked, since the group change alone would not share the file; with the relabel run it is asked again.
        RUN_EXTRA_ENV=(PATH="${sbin_path}")
        : > "${R}/pl/both.txt"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pl/both.txt"
        chmod 0640 "${R}/pl/both.txt"; chcon -t user_tmp_t "${R}/pl/both.txt"
        cli_stub_reset; drive cli ai-tools.projects.claim "${R}/pl"
        if [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; then
            expect "relabel not run, enforcing: the group question is not asked" out_has_text "group repair not offered"
        else
            expect "relabel not run, not enforcing: the group question is asked" out_lacks_text "group repair not offered"
        fi
        expect "the drift left on both lists exits 4"                 rc_is 4
        cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pl"
        expect "relabel run: the group question is asked"             out_lacks_text "group repair not offered"
        rm -f "${R}/pl/both.txt"
        RUN_EXTRA_ENV=()
    fi
    cli_stub_reset

    # ── B3. Claim: the traverse grant takes the gate ─────────────────────────────────
    # A claimed project under a parent the sandbox account cannot enter has one pending step, the traverse grant,
    # which makes the tree reachable with whatever readable secrets were added since its last scan. So an accepted grant
    # runs the secret scan ahead of the setfacl, and a declined scan leaves the parent as it was. The question is
    # default-NO and no flag answers it, so the accepted answer is typed on a pseudo-terminal; the grant is
    # an unprivileged setfacl, which the sudo shim does not see, so it is read back from the parent. The rows run
    # where the fixture has no other pending step: on a host with SELinux enabled its files would read as label drift,
    # whose question would take the typed answer and, accepted, the gate on its own.
    section "ai-tools.projects.claim: traverse grant"
    reach_fx="${R}/reach"; reach_proj="${reach_fx}/proj"
    claimed_fixture "${reach_proj}"; rm -f "${reach_proj}/moved-in.txt"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${reach_fx}"; chmod 0700 "${reach_fx}"
    reach_why=""
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" != Disabled ]]; then
        reach_why="SELinux is enabled, so the fixture's files would read as label drift"
    elif ! runuser -u "${SANDBOX_USER}" -- test -x "${R}" 2>/dev/null; then
        reach_why="the sandbox account cannot enter ${R}, so the grant would fall on a directory outside the fixtures"
    elif ! command -v script >/dev/null 2>&1; then
        reach_why="script(1) not available for a pseudo-terminal"
    fi
    if [[ -n "${reach_why}" ]]; then
        skip "claim traverse-grant rows, ${AI_TOOLS_CLI_SPELLING:-collection} spelling" "${reach_why}"
    else
        granted()     { grep -qE "^user:${SANDBOX_USER}:..x" <<<"$(getfacl -p "${reach_fx}" 2>/dev/null)"; }
        not_granted() { ! granted; }
        seed "@ ${reach_proj}"; seed_gc "${reach_proj}"
        cli_stub_reset; drive cli ai-tools.projects.claim "${reach_proj}"
        expect "a claimed project with the grant pending exits 0 with no terminal" rc_is 0
        expect "the declined grant runs no secret scan"                   not_called ai-tools-lockdown
        expect "the declined grant leaves the parent as it was"           not_granted
        cli_stub_reset; drive cli_tty 'y\n' ai-tools.projects.claim "${reach_proj}"
        expect "the accepted grant exits 0"                               rc_is 0
        expect "the accepted grant runs the secret scan"                  cli_called ai-tools-lockdown "^--gate${T}--${T}"
        expect "the accepted grant is applied once the scan passed"       granted
        setfacl -x "u:${SANDBOX_USER}" "${reach_fx}"
        cli_stub_reset; cli_stub_secrets "${reach_proj}/.env"; cli_stub_decline_lockdown
        drive cli_tty 'y\n' ai-tools.projects.claim "${reach_proj}"
        expect "a declined scan stops the claim"                          rc_not0
        expect "a declined scan leaves the parent as it was"              not_granted
        cli_stub_reset
    fi

    # ── B3b. Claim: the traverse grant inside a registered project ─────────────────────
    # An ancestor the sandbox account does not traverse, inside the registered project ${R}/tgp: one holding uid 65533's
    # entry under a mask of ---, one whose group entry holds search under that mask, in the projects user's group
    # and in the sandbox group. The grant's mask would bring search into effect for the first two, so the claim
    # does not offer it there and names the directory, the project and the entry; in the sandbox group, and for the same
    # entry outside every project, the grant is offered as before, and a run without a terminal declines it and prints
    # the setfacl. The claims take `--yes` and no answer typed, so the rows run on a host with SELinux enabled as well.
    # A create at a location under the first ancestor is refused before anything exists.
    section "ai-tools.projects.claim: the traverse grant inside a registered project"
    local tg_dir
    for tg_dir in tgp/n tgp/g tgp/s tgo/n; do
        mkdir -p "${R}/${tg_dir}/inner"; printf '# inner\n' > "${R}/${tg_dir}/inner/README.md"
    done
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${R}/tgp" "${R}/tgo"
    chmod 0755 "${R}/tgp" "${R}/tgo"
    chmod 0700 "${R}/tgp/n" "${R}/tgp/g" "${R}/tgp/s" "${R}/tgo/n"
    chmod 0750 "${R}/tgp/n/inner" "${R}/tgp/g/inner" "${R}/tgp/s/inner" "${R}/tgo/n/inner"
    chgrp "${SANDBOX_GROUP}" "${R}/tgp/s"
    setfacl -n -m "u:65533:r-x,m::---" "${R}/tgp/n" "${R}/tgo/n"
    setfacl -n -m "g::r-x,m::---" "${R}/tgp/g" "${R}/tgp/s"
    tg_unchanged() {  # tg_unchanged <dir>: the directory holds no entry for the sandbox account, and its mask is ---
        local acl; acl="$(getfacl -p -c -n -- "$1" 2>/dev/null)" || return 1
        ! grep -q "^user:$(id -u "${SANDBOX_USER}"):" <<<"${acl}" && grep -qx "mask::---" <<<"${acl}"
    }
    tg_unchanged_entry() {  # tg_unchanged_entry <dir>: the directory holds no entry for the sandbox account
        local acl; acl="$(getfacl -p -c -n -- "$1" 2>/dev/null)" || return 1
        ! grep -q "^user:$(id -u "${SANDBOX_USER}"):" <<<"${acl}"
    }
    expect "control: the sandbox account cannot enter the named entry's directory" \
        bash -c '! runuser -u "$1" -- test -x "$2"' _ "${SANDBOX_USER}" "${R}/tgp/n"
    seed "@ ${R}/tgp"; cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/tgp/n/inner"
    expect "a claim under a directory whose named entry the grant would widen goes on" rc_is 0
    expect "the block names the blocking directory"                   out_line_has_text "Blocking directory:" "${R}/tgp/n"
    expect "the block names the registered project"                   out_line_has_text "Registered project:" "${R}/tgp"
    expect "the block names the entry"                                out_line_has_text "Affected ACL entry:" "user:65533:r-x"
    expect "the block names both masks"                               out_line_has_text "Access mask:" "--- -> --x"
    expect "the block names the clone"                                out_has_text "atr projects clone"
    expect "the grant is not offered there"                           out_lacks_text "parent directories block the agent"
    expect "the directory's ACL is as it was"                         tg_unchanged "${R}/tgp/n"
    seed "@ ${R}/tgp"; cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/tgp/g/inner"
    expect "an owning group of another group: the block names its entry" \
        out_line_has_text "Affected ACL entry:" "group::r-x (owning group ${PROJECTS_GROUP})"
    expect "and the grant is not offered there"                       out_lacks_text "parent directories block the agent"
    expect "and the directory's ACL is as it was"                     tg_unchanged "${R}/tgp/g"
    seed "@ ${R}/tgp"; cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/tgp/s/inner"
    expect "an owning group that is the sandbox group: the grant is offered" out_has_text "parent directories block the agent"
    expect "and its setfacl is printed without a terminal"            out_line_has_text "setfacl" "${R}/tgp/s"
    expect "and no block names an entry"                              out_lacks_text "Affected ACL entry:"
    seed; cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/tgo/n/inner"
    expect "outside every project the same entry leaves the grant offered" out_has_text "parent directories block the agent"
    expect "and its setfacl is printed without a terminal"            out_line_has_text "setfacl" "${R}/tgo/n"
    seed "@ ${R}/tgp"; cli_stub_reset; drive cli ai-tools.projects.create "${R}/tgp/n/new"
    expect "a create under that directory is refused"                 rc_not0
    expect "that refusal says nothing was created"                    out_has_text "Nothing has been created."
    expect "and names the entry"                                      out_line_has_text "Affected ACL entry:" "user:65533:r-x"
    expect "and the location does not exist"                          test ! -e "${R}/tgp/n/new"
    # The review offers the grant on an ancestor inside the registered project ${R}/tgq, and the apply reads it again:
    # a getfacl ahead of the real one on the run's PATH answers for that ancestor with uid 65533's entry under a mask
    # of --- once the call log holds the gate's call, which comes between the question and the apply. The apply does
    # not write, names the directory and the entry, does not print a setfacl command, and the claim, every step tried,
    # closes completed with permission errors and without pointing at a command. The grant is accepted on a terminal,
    # and a getenforce reporting SELinux disabled keeps the label step out, as B3's rows do.
    local tgq_bin="${R}/getfacl-after-gate-bin" tgq_why=""
    if ! runuser -u "${SANDBOX_USER}" -- test -x "${R}" 2>/dev/null; then
        tgq_why="the sandbox account cannot enter ${R}, so the grant would fall on a directory outside the fixtures"
    elif ! command -v script >/dev/null 2>&1; then
        tgq_why="script(1) not available for a pseudo-terminal"
    fi
    if [[ -n "${tgq_why}" ]]; then
        skip "the traverse grant read again at the apply" "${tgq_why}"
    else
        mkdir -p "${R}/tgq/a/inner" "${tgq_bin}"; printf '# inner\n' > "${R}/tgq/a/inner/README.md"
        chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${R}/tgq"
        chmod 0755 "${R}/tgq"; chmod 0700 "${R}/tgq/a"; chmod 0750 "${R}/tgq/a/inner"
        printf '#!/bin/sh\nfor a in "$@"; do last="$a"; done\nif [ "$last" = "%s" ] && grep -q "^ai-tools-lockdown" "%s"; then\n    printf "user::rwx\\nuser:65533:r-x\\ngroup::---\\nmask::---\\nother::---\\n"; exit 0\nfi\nexec %s "$@"\n' \
            "${R}/tgq/a" "${CLI_STUB_LOG}" "$(type -P getfacl)" > "${tgq_bin}/getfacl"
        printf '#!/bin/sh\necho Disabled\n' > "${tgq_bin}/getenforce"
        chmod 0755 "${tgq_bin}" "${tgq_bin}/getfacl" "${tgq_bin}/getenforce"
        RUN_EXTRA_ENV=(PATH="${tgq_bin}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
        seed "@ ${R}/tgq"; cli_stub_reset
        drive cli_tty 'y\n' ai-tools.projects.claim "$(f yes)" "${R}/tgq/a/inner"
        expect "control: the review offers the grant on the ancestor"    out_has_text "parent directories block the agent"
        expect "control: the gate runs ahead of the apply"               cli_called ai-tools-lockdown "^--gate${T}"
        expect "the apply's own reading stops the grant"                 out_has_text "Traverse access was not granted."
        expect "and names the entry"                                     out_line_has_text "Affected ACL entry:" "user:65533:r-x"
        expect "and the mask it proposed"                                out_line_has_text "Proposed access mask:" "--- -> --x"
        expect "the ancestor takes no entry for the sandbox account"      tg_unchanged_entry "${R}/tgq/a"
        expect "no setfacl command is printed for it"                    out_lacks_text "setfacl -n -m u:${SANDBOX_USER}:--x"
        expect "the claim ends at 1"                                     rc_is 1
        expect "and closes completed with permission errors"             out_has_text "Claim completed with permission errors."
        expect "without pointing at a command"                           out_has_text "Correct the reported errors before continuing work in this project."
        RUN_EXTRA_ENV=()
    fi
    cli_stub_reset

    # ── B4. Claim: another account's masked entry ───────────────────────────────────────
    # A tree holding an entry for uid 65533 that the claim's mask would bring into effect, on a file and on a directory.
    # The owner-side read lists both under the review's notice, with the entry, and leaves out the file under the left
    # directory and the plain file beside them; the helpers are stubs, so the walk itself is unit/setfacl.sh's.
    section "ai-tools.projects.claim: a path whose ACL holds another account's masked entry"
    mkdir -p "${R}/pm/dir"; : > "${R}/pm/file"; : > "${R}/pm/dir/inner"; : > "${R}/pm/plain"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pm"
    chmod 0750 "${R}/pm" "${R}/pm/dir"; chmod 0640 "${R}/pm/file" "${R}/pm/dir/inner" "${R}/pm/plain"
    setfacl -n -m "u:65533:rw-,m::r--" "${R}/pm/file"; setfacl -n -m "u:65533:rwx,m::r-x" "${R}/pm/dir"
    # The file under the left directory holds a masked entry of its own, so its absence from the notice is the left
    # directory's doing, which a re-claim after the directory's entry is removed shows.
    setfacl -n -m "u:65533:rw-,m::r--" "${R}/pm/dir/inner"
    # The operators group's entry is passed over under the clone area alone, so outside it the notice lists the file.
    : > "${R}/pm/ops"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pm/ops"; chmod 0640 "${R}/pm/ops"
    setfacl -n -m "g:ai-ops:rw-,m::r--" "${R}/pm/ops"
    seed
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pm"
    expect "a first claim over masked entries exits 0"                rc_is 0
    # notice_lists <entry> <path>: the notice names <entry> on a line and <path> on the line after it.
    notice_lists() {
        local entry_lines
        entry_lines="$(grep -A1 -F -- "$1" <<<"${out}")" || entry_lines=""
        grep -qxF -- "        $2" <<<"${entry_lines}"
    }
    expect "the review prints the notice"                             out_has_text "NOTICE: some paths may be skipped during the claim"
    expect "the notice counts the three conflicting entries"          out_line_has_text "Conflicting ACL entries:" "3 paths"
    expect "the notice lists the file under its entry"                notice_lists "user:65533:rw-" "${R}/pm/file"
    expect "the notice lists the directory under its entry"           notice_lists "user:65533:rwx" "${R}/pm/dir"
    expect "the notice leaves out the file under the left directory"  out_lacks_text "${R}/pm/dir/inner"
    expect "the notice leaves out the plain file"                     out_lacks_text "${R}/pm/plain"
    expect "outside the clone area the notice lists the operators group's masked entry" \
        notice_lists "group:$(getent group ai-ops | cut -d: -f3):rw-" "${R}/pm/ops"
    expect "the claim still walks the tree"                           cli_called ai-tools-setfacl "${R}/pm$"
    setfacl -x "u:65533" "${R}/pm/dir"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pm"
    expect "with the directory's entry gone, the notice lists the file under it with its own entry" \
        notice_lists "user:65533:rw-" "${R}/pm/dir/inner"
    expect "and no longer the directory" bash -c '! grep -qxF -- "        $1" <<<"$2"' _ "${R}/pm/dir" "${out}"

    # A project root holding such an entry is refused before the first write: a first claim under one code, a listed
    # root and a disabled one under the other, each with the registry byte-identical and no helper reached. The same
    # root without the entry is the control that the claim goes on.
    mkdir -p "${R}/pr"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pr"; chmod 0750 "${R}/pr"
    setfacl -n -m "u:65533:rwx,m::r-x" "${R}/pr"
    local masked_line masked_code masked_before
    for masked_line in "" "@ ${R}/pr" "% ${R}/pr"; do
        if [[ -n "${masked_line}" ]]; then seed "${masked_line}"; masked_code=MSG-W8K8; else seed; masked_code=MSG-F3Q3; fi
        masked_before="$(sha "${AL}")"
        cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pr"
        assert_msg "${masked_code}" "${out}" "a root holding a masked entry, registry '${masked_line:-none}', is refused"
        expect "that refusal exits 1"                                 rc_is 1
        expect "that refusal names the entry"                         out_has_text "user:65533:rwx"
        expect "that refusal leaves the registry byte-identical"      test "$(sha "${AL}")" = "${masked_before}"
        expect "that refusal reaches no helper"                       cli_log_empty
    done
    setfacl -x "u:65533" "${R}/pr"
    seed; cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pr"
    expect "control: the root without the entry is claimed"           rc_is 0

    # On a re-claim, a file moved in with the projects user's group that holds a masked entry is left out of the group
    # drift list, and a file in the sandbox group carrying an earlier claim's narrow entries and a masked entry is left
    # out of the narrow-entry list, so neither is offered for a repair the walk does not make. The moved-in file beside
    # them is the control that the drift scan ran. With that file gone and no other step pending, a second claim closes
    # at 0 and prints the notice again.
    claimed_fixture "${R}/pq"
    : > "${R}/pq/left-drift"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pq/left-drift"; chmod 0640 "${R}/pq/left-drift"
    setfacl -n -m "u:65533:rw-,m::r--" "${R}/pq/left-drift"
    : > "${R}/pq/left-narrow"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${R}/pq/left-narrow"; chmod 0660 "${R}/pq/left-narrow"
    setfacl -n -m "u:${PROJECTS_USER}:rw-,g:${SANDBOX_GROUP}:rw-,u:65533:rw-,m::r--" "${R}/pq/left-narrow"
    seed "@ ${R}/pq"; seed_gc "${R}/pq"
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f format)" tsv "$(f yes)" "${R}/pq"
    expect "control: the moved-in file is group drift"                out_line_has_text group-not-fixed "${R}/pq/moved-in.txt"
    expect "the masked drifted file takes no row"                     out_lacks_text "${R}/pq/left-drift"
    expect "the masked narrow file takes no row"                      out_lacks_text "${R}/pq/left-narrow"
    expect "the notice lists both"                                    test -n "$(grep -F "${R}/pq/left-drift" "${R}/.stderr")" -a -n "$(grep -F "${R}/pq/left-narrow" "${R}/.stderr")"
    expect "the page offers no entries repair"                        test -z "$(grep -F "ACL entries from an earlier claim" "${R}/.stderr")"
    rm -f "${R}/pq/moved-in.txt"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pq"
    expect "a second claim with only left paths closes at 0"          rc_is 0
    expect "the second claim prints the notice again"                 out_has_text "NOTICE: some paths may be skipped during the claim"

    # ── B4b. Claim: the permissions for others on a path the claim leaves ──────────────
    # A claimed tree whose one other pending step would be the label, which a getenforce reporting SELinux disabled
    # takes away, holding a file the claim leaves for uid 65533's masked entry, with read for others. The re-claim names
    # the removal, runs `ai-tools-setfacl --remove-other-bits` and not the grant walk, and says so; with the permissions
    # gone, as the helper leaves them (unit/setfacl.sh drives the helper), a second re-claim ends as a fully claimed
    # project. The same tree with a `.git` to share, a question a run without a terminal answers yes, runs the grant
    # walk and not the removal; a removal the stubbed helper fails, or whose output is not one `removed <count>` line,
    # ends the claim as a step that did not complete, the last one pending, so without the question. A tree whose one
    # path needing the removal comes past the review list's cap, in the order the scan reads the tree, still takes it.
    section "ai-tools.projects.claim: the permissions for others on a path the claim leaves"
    local removal_off="${R}/selinux-off-removal-bin" removal_tree
    mkdir -p "${removal_off}"; printf '#!/bin/sh\necho Disabled\n' > "${removal_off}/getenforce"
    chmod 0755 "${removal_off}" "${removal_off}/getenforce"
    RUN_EXTRA_ENV=(PATH="${removal_off}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    for removal_tree in prm prg prf; do
        claimed_fixture "${R}/${removal_tree}"; rm -f "${R}/${removal_tree}/moved-in.txt"
        : > "${R}/${removal_tree}/left-o"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${R}/${removal_tree}/left-o"
        chmod 0664 "${R}/${removal_tree}/left-o"; setfacl -n -m "u:65533:rw-,m::r--" "${R}/${removal_tree}/left-o"
    done
    # The repository git makes inside the claimed fixture inherits its setgid group and default ACL, which reads
    # as a .git already shared; the projects user's own group makes it one the claim offers to share.
    runuser -u "${PROJECTS_USER}" -- git -C "${R}/prg" init -q 2>/dev/null
    chgrp "${PROJECTS_GROUP}" "${R}/prg/.git"
    expect "control: the left file holds read for others under its masked entry" test "$(perm "${R}/prm/left-o")" = 644
    seed "@ ${R}/prm"; seed_gc "${R}/prm"
    cli_stub_reset; cli_stub_output ai-tools-setfacl "removed 1"; drive cli ai-tools.projects.claim "$(f yes)" "${R}/prm"
    expect "a re-claim with such a path exits 0"                      rc_is 0
    expect "the review names the removal"                             out_has_text "remove permissions for others (o=) from 1 path where"
    expect "the claim runs the removal"                               cli_called ai-tools-setfacl "^--remove-other-bits${T}${R}/prm$"
    expect "and no other ai-tools-setfacl walk"                       test "$(cli_call_count ai-tools-setfacl)" = 1
    expect "the result line names the removal"                        out_has_text "Permissions for others (o=) removed from 1 path."
    local removal_output
    for removal_output in "" "removed 08" "removed 1 2"; do
        cli_stub_reset; [[ -z "${removal_output}" ]] || cli_stub_output ai-tools-setfacl "${removal_output}"
        drive cli ai-tools.projects.claim "$(f yes)" "${R}/prm"
        expect "a removal exiting 0 with output '${removal_output}' is a step that did not apply, exit 1" rc_is 1
        expect "it says the permissions may remain (output '${removal_output}')" \
            out_has_text "WARNING: permissions for others may remain"
        expect "and does not name a count (output '${removal_output}')" out_lacks_text "No permissions for others needed removal"
    done
    chmod o-rwx "${R}/prm/left-o"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/prm"
    expect "with the permissions gone, a second re-claim has nothing to do" out_has_text "already fully claimed -- nothing to do"
    expect "and calls no helper that writes"                          not_called ai-tools-setfacl
    seed "@ ${R}/prg"; seed_gc "${R}/prg"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/prg"
    expect "control: the .git share, a question a run without a terminal answers yes, exits 0" rc_is 0
    expect "and runs the grant walk, leaving the declined group repair's paths" \
        cli_called ai-tools-setfacl "^--with-git${T}--skip-drifted${T}${R}/prg$"
    expect "as the one ai-tools-setfacl call"                       test "$(cli_call_count ai-tools-setfacl)" = 1
    expect "and the removal does not run beside it" \
        bash -c '! grep -q -- "^--remove-other-bits" <<<"$1"' _ "$(cli_calls ai-tools-setfacl)"
    seed "@ ${R}/prf"; seed_gc "${R}/prf"
    cli_stub_reset; cli_stub_fail ai-tools-setfacl; drive cli ai-tools.projects.claim "$(f yes)" "${R}/prf"
    expect "a removal that fails ends the claim at 1"                 rc_is 1
    expect "it says the permissions may remain"                       out_has_text "WARNING: permissions for others may remain"
    expect "it prints the command that retries it"                    out_line_has_text "--remove-other-bits" "${R}/prf"
    expect "the last pending step failing is not followed by the question" \
        out_lacks_text "Some changes may already have been applied."
    expect "and the claim closes completed with permission errors"    out_has_text "Claim completed with permission errors."
    # 202 left files, each without permissions for others but the last the scan reads, which takes read for others:
    # the review list stops at the cap, which that file is past, and the totals still name it.
    local cap_tree="${R}/prc" cap_index cap_last=""
    claimed_fixture "${cap_tree}"; rm -f "${cap_tree}/moved-in.txt"
    for (( cap_index = 0; cap_index < 202; cap_index++ )); do : > "${cap_tree}/left-${cap_index}"; done
    chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${cap_tree}"/left-*; chmod 0640 "${cap_tree}"/left-*
    setfacl -n -m "u:65533:rw-,m::r--" "${cap_tree}"/left-*
    while IFS= read -r -d '' cap_index; do cap_last="${cap_index}"; done \
        < <(find "${cap_tree}" -xdev -type f -name 'left-*' -print0)
    chmod o+r "${cap_last}"
    seed "@ ${cap_tree}"; seed_gc "${cap_tree}"
    cli_stub_reset; cli_stub_output ai-tools-setfacl "removed 1"; drive cli ai-tools.projects.claim "$(f yes)" "${cap_tree}"
    expect "control: the one path holding permissions for others is past the review list's cap" out_lacks_text "${cap_last}"
    expect "a claim whose one path needing the removal is past the cap still runs it" \
        cli_called ai-tools-setfacl "^--remove-other-bits${T}${cap_tree}$"
    expect "and exits 0"                                              rc_is 0
    RUN_EXTRA_ENV=()
    cli_stub_reset

    # ── B4c. Claim: a project root a walking helper left ──────────────────────────────
    # The stubbed setgid helper exits 4, the status for a project root it left for another account's entry, and then
    # the stubbed ACL helper exits 5, the status for a root whose ACL did not read. The claim says the step
    # was not applied, skips the steps after it, keeps the registry line, names the step and the reason, and exits 1,
    # by its own path and not the one a failed root step takes, which asks whether to go on and closes with its own
    # block. A failed root step of another status is the control that takes that path. The removal of the permissions
    # for others takes the same stop for 4 and 5 from its helper, over a tree whose label step, pending
    # under a getenforce reporting SELinux enforcing, does not run after it.
    section "ai-tools.projects.claim: a project root a walking helper left"
    local left_root="${R}/plr" left_selinux_on="${R}/selinux-on-left-bin"
    mkdir -p "${left_selinux_on}"; printf '#!/bin/sh\necho Enforcing\n' > "${left_selinux_on}/getenforce"
    chmod 0755 "${left_selinux_on}" "${left_selinux_on}/getenforce"
    mkdir -p "${left_root}"; printf '# left\n' > "${left_root}/README.md"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${left_root}"; chmod 0750 "${left_root}"; chmod 0640 "${left_root}/README.md"
    seed; cli_stub_reset; cli_stub_fail_status ai-tools-setgid 4
    drive cli ai-tools.projects.claim "$(f yes)" "${left_root}"
    expect "a root the setgid helper left ends the claim at 1"        rc_is 1
    expect "the step line says it was not applied"                    out_has_text "Group and setgid: not applied -- project directory ACL check failed"
    expect "the block names the step"                                 out_line_has_text "Stopped at:" "Group and setgid"
    expect "the block names the reason"                               out_has_text "Granting access would widen another account's"
    expect "the steps after it are skipped"                           not_called ai-tools-setfacl
    expect "not by the close of a failed root step"                   out_lacks_text "WARNING: the claim did not complete"
    expect "the registry line stays"                                  st_is "${left_root}" enabled
    seed; cli_stub_reset; cli_stub_fail_status ai-tools-setfacl 5
    drive cli ai-tools.projects.claim "$(f yes)" "${left_root}"
    expect "a root whose ACL the ACL helper did not read ends the claim at 1" rc_is 1
    expect "the block names that step"                                out_line_has_text "Stopped at:" "Group-permission ACL"
    expect "and that reason"                                          out_has_text "The project directory's ACL could not be verified."
    RUN_EXTRA_ENV=(PATH="${left_selinux_on}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed; cli_stub_reset; cli_stub_fail_status ai-tools-setfacl 1
    drive cli ai-tools.projects.claim "$(f yes)" "${left_root}"
    expect "control: a failed ACL step of another status, the label step after it, asks whether to go on" \
        out_has_text "Some changes may already have been applied."
    expect "and closes as a claim that did not complete"              out_has_text "WARNING: the claim did not complete"
    expect "and does not name a stop at the step"                     out_lacks_text "Stopped at:"
    local removal_left_status removal_left_tree="${R}/prl"
    claimed_fixture "${removal_left_tree}"; rm -f "${removal_left_tree}/moved-in.txt"
    : > "${removal_left_tree}/left-o"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${removal_left_tree}/left-o"
    chmod 0664 "${removal_left_tree}/left-o"; setfacl -n -m "u:65533:rw-,m::r--" "${removal_left_tree}/left-o"
    for removal_left_status in 4 5; do
        seed "@ ${removal_left_tree}"; seed_gc "${removal_left_tree}"
        cli_stub_reset; cli_stub_output ai-tools-setfacl "removed 0"
        cli_stub_fail_status ai-tools-setfacl "${removal_left_status}"
        drive cli ai-tools.projects.claim "$(f yes)" "${removal_left_tree}"
        expect "control: the removal runs over the left root (${removal_left_status})" \
            cli_called ai-tools-setfacl "^--remove-other-bits${T}${removal_left_tree}$"
        expect "a removal exiting ${removal_left_status} ends the claim at 1" rc_is 1
        expect "its line says the removal is incomplete (${removal_left_status})" \
            out_has_text "Permissions for others (o=): incomplete -- project directory ACL check failed"
        expect "the block names the removal step (${removal_left_status})" \
            out_line_has_text "Stopped at:" "Permissions for others (o=)"
        expect "the claim does not ask whether to go on (${removal_left_status})" \
            out_lacks_text "Some changes may already have been applied."
        expect "the pending label step does not run (${removal_left_status})" not_called ai-tools-relabel
        expect "the registry line stays (${removal_left_status})"     st_is "${removal_left_tree}" enabled
    done
    RUN_EXTRA_ENV=()
    cli_stub_reset

    # ── B4d. Claim: a walk that exits 1 ──────────────────────────────────────────────────
    # The stubbed setgid helper exits 1, a walk that could not write a path, ahead of the ACL step and the label step
    # a getenforce reporting SELinux enforcing keeps pending. Without a terminal the question takes its default
    # of No: no later step runs and the claim closes as one that did not complete. A Yes on a terminal tries the later
    # steps, and the claim closes completed with permission errors. A failure of the last pending step, the ACL step
    # with the label taken away by a getenforce reporting SELinux disabled, is not followed by the question and closes
    # with that block too. Each ends at 1 with the registry line in place.
    section "ai-tools.projects.claim: a walk that exits 1"
    local walk_root="${R}/pwf"
    mkdir -p "${walk_root}"; printf '# walk\n' > "${walk_root}/README.md"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${walk_root}"; chmod 0750 "${walk_root}"; chmod 0640 "${walk_root}/README.md"
    RUN_EXTRA_ENV=(PATH="${left_selinux_on}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed; cli_stub_reset; cli_stub_fail ai-tools-setgid
    drive cli ai-tools.projects.claim "$(f yes)" "${walk_root}"
    expect "a walk exiting 1 ends the claim at 1"                     rc_is 1
    expect "its step line says the changes did not complete"          out_has_text "Group and setgid changes did not complete."
    expect "and prints the command that retries it"                   out_line_has_text "ai-tools-setgid" "${walk_root}"
    expect "the claim asks whether to go on"                          out_has_text "Some changes may already have been applied."
    expect "declined, the ACL step does not run"                      not_called ai-tools-setfacl
    expect "declined, the label step does not run"                    not_called ai-tools-relabel
    expect "declined, the claim closes as one that did not complete"  out_has_text "WARNING: the claim did not complete"
    expect "naming the steps not attempted"                           out_has_text "1 step failed. The remaining steps were not attempted."
    expect "the registry line stays"                                  st_is "${walk_root}" enabled
    seed; cli_stub_reset; cli_stub_fail ai-tools-setgid
    drive cli_tty 'y\n' ai-tools.projects.claim "$(f yes)" "${walk_root}"
    expect "accepted, the claim ends at 1"                            rc_is 1
    expect "accepted, the ACL step runs"                              cli_called ai-tools-setfacl "${walk_root}$"
    expect "accepted, the label step runs"                            cli_called ai-tools-relabel "${walk_root}$"
    expect "accepted, the claim closes completed with permission errors" \
        out_has_text "Claim completed with permission errors."
    expect "and not as one that did not complete"                     out_lacks_text "WARNING: the claim did not complete"
    RUN_EXTRA_ENV=(PATH="${removal_off}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed; cli_stub_reset; cli_stub_fail ai-tools-setfacl
    drive cli ai-tools.projects.claim "$(f yes)" "${walk_root}"
    expect "the last pending step failing ends the claim at 1"        rc_is 1
    expect "its step line says the changes did not complete"          out_has_text "Group-permission ACL changes did not complete."
    expect "it is not followed by the question"                       out_lacks_text "Some changes may already have been applied."
    expect "and the claim closes completed with permission errors"    out_has_text "Claim completed with permission errors."
    # A project path holding a space: each retry command the step lines print carries the path as one word.
    local walk_spaced="${R}/pwf spaced"
    mkdir -p "${walk_spaced}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${walk_spaced}"; chmod 0750 "${walk_spaced}"
    seed; cli_stub_reset; cli_stub_fail ai-tools-setgid ai-tools-setfacl
    drive cli_tty 'y\n' ai-tools.projects.claim "$(f yes)" "${walk_spaced}"
    expect "the group step's retry names a spaced path as one word"   out_has_text "ai-tools-setgid $(printf '%q' "${walk_spaced}")"
    expect "and the ACL step's retry too"                             out_has_text "ai-tools-setfacl $(printf '%q' "${walk_spaced}")"
    rm -rf "${walk_spaced}"
    RUN_EXTRA_ENV=()
    cli_stub_reset

    # ── B5. Claim: a directory holding registered projects ─────────────────────────────
    # A target with registered projects under it and no line of its own: the review warns and asks, with a default
    # of No that neither `--yes` nor AI_TOOLS_ASSUME_YES answers. Without a terminal, with `--yes`, with the variable,
    # and with Enter on a terminal, the claim ends at 1 with the registry byte-identical and no helper reached; a Yes
    # goes on to the review, here declined at the proceed question. A target without an entry under it, and a registered
    # target holding one, are not asked; a target whose one entry under it is disabled is.
    section "ai-tools.projects.claim: a directory holding registered projects"
    mkdir -p "${R}/pp/app" "${R}/pp/tools" "${R}/pp/notes"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pp"; chmod 0750 "${R}/pp" "${R}/pp/app" "${R}/pp/tools" "${R}/pp/notes"
    local nested_before nested_way
    seed "@ ${R}/pp/app" "% ${R}/pp/tools"; nested_before="$(sha "${AL}")"
    for nested_way in plain yes assume; do
        cli_stub_reset
        case "${nested_way}" in
            plain)  drive cli ai-tools.projects.claim "${R}/pp" ;;
            yes)    drive cli ai-tools.projects.claim "$(f yes)" "${R}/pp" ;;
            assume) RUN_EXTRA_ENV=(AI_TOOLS_ASSUME_YES=1); drive cli ai-tools.projects.claim "$(f yes)" "${R}/pp"; RUN_EXTRA_ENV=() ;;
        esac
        expect "the warning is printed (${nested_way})"               out_has_text "WARNING: this directory holds registered projects"
        expect "the warning lists the disabled entry (${nested_way})" out_has_text "${R}/pp/tools"
        expect "the claim declines at 1 (${nested_way})"              rc_is 1
        expect "the registry is byte-identical (${nested_way})"       test "$(sha "${AL}")" = "${nested_before}"
        expect "no helper is reached (${nested_way})"                 cli_log_empty
    done
    if command -v script >/dev/null 2>&1; then
        cli_stub_reset; drive cli_tty '\n' ai-tools.projects.claim "${R}/pp"
        expect "Enter takes the default and declines"                 rc_is 1
        expect "Enter leaves the registry byte-identical"             test "$(sha "${AL}")" = "${nested_before}"
        cli_stub_reset; drive cli_tty 'y\nn\n' ai-tools.projects.claim "${R}/pp"
        expect "a Yes goes on to the review"                          out_has_text "pending:"
        expect "a Yes reaches the proceed question"                   out_has_text "Apply these pending steps"
        expect "the declined proceed leaves the registry as it was"   test "$(sha "${AL}")" = "${nested_before}"
    else
        skip "the nested-projects question on a terminal" "script(1) not available for a pseudo-terminal"
    fi
    seed "@ ${R}/pp/app"
    cli_stub_reset; drive cli ai-tools.projects.claim "${R}/pp/notes"
    expect "a target without an entry under it is not asked"          out_lacks_text "WARNING: this directory holds registered projects"
    seed "@ ${R}/pp" "@ ${R}/pp/app"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pp"
    expect "a registered target holding one is not asked"             out_lacks_text "WARNING: this directory holds registered projects"
    expect "and names it on the plain line"                           out_has_text "registered project(s) under it"
    seed "% ${R}/pp/tools"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/pp"
    expect "a target whose one entry under it is disabled is asked"   out_has_text "WARNING: this directory holds registered projects"
    # A `--for` claim reads the target operator's registry, through its snapshot, and not the invoker's.
    mkdir -p "${R}/fornest/inner"; chown -R "${FOR_USER}:${FOR_GROUP}" "${R}/fornest"; chmod 0755 "${R}/fornest" "${R}/fornest/inner"
    seed; seed_for "@ ${R}/fornest/inner"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/fornest"
    expect "a --for claim asks from the target's registry"            out_has_text "WARNING: this directory holds registered projects"
    expect "and declines at 1 without a terminal"                     rc_is 1
    seed "@ ${R}/fornest/inner"; seed_for
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/fornest"
    expect "control: the invoker's entry under it is not read on a --for claim" \
        out_lacks_text "WARNING: this directory holds registered projects"

    # ── C. Create ─────────────────────────────────────────────────────────────────────
    section "ai-tools.projects.create"
    seed "@ ${R}/pa"
    drive cli ai-tools.projects.create
    expect "create without a path is refused"                         rc_not0
    expect "the refused create reaches no helper"                     cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.create "${R}/new"
    expect "create exits 0"                                           rc_is 0
    expect "create makes the directory"                               test -d "${R}/new"
    expect "create initialises git"                                   test -d "${R}/new/.git"
    expect "create seeds a README"                                    test -f "${R}/new/README.md"
    expect "create registers the project"                             st_is "${R}/new" enabled
    expect "create registers safe.directory"                          cli_called ai-tools-safedir "^${R}/new$"
    expect "create sets the group and setgid"                         cli_called ai-tools-setgid "^${R}/new$"
    expect "create applies the ACL"                                   cli_called ai-tools-setfacl "${R}/new$"
    expect "create skips the secret scan on the tree it just made"   not_called ai-tools-lockdown
    # The `.git` question is asked on a new tree too, default yes: without a terminal the default shares `.git`,
    # and at a pseudo-terminal an `n` keeps it out of the ACL step.
    expect "without a terminal the .git question takes its default, --with-git" cli_called ai-tools-setfacl "^--with-git${T}${R}/new$"
    cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${R}/new-nogit"
    expect "create at a terminal answered n exits 0"                  rc_is 0
    expect "the ACL step runs without --with-git"                     cli_called ai-tools-setfacl "^${R}/new-nogit$"
    expect "and is not asked for .git"                                cli_log_lacks ai-tools-setfacl "--with-git"
    # A declined share leaves .git as the create set it, which the stubbed helpers do not change: no access for other
    # accounts, the owner's primary group, no group write, and no ACL entry naming the sandbox account or its group --
    # under a 022 umask, under 002 (the default a user-private-group login takes on RHEL and Fedora) and 000, where git
    # builds .git group-writable, under a 077 one, and under a setgid parent in the sandbox group, where git builds .git
    # in that group.
    git_withheld() {  # git_withheld <dir>: .git carries no other bit, the projects group, no sandbox ACL entry
        [[ -z "$(find "$1/.git" -perm /o=rwx -print -quit)" ]] \
            && [[ "$(stat -c %G -- "$1/.git")" == "${PROJECTS_GROUP}" ]] \
            && [[ -z "$(find "$1/.git" ! -group "${PROJECTS_GROUP}" -print -quit)" ]] \
            && ! grep -qE "^(default:)?(user:${SANDBOX_USER}|group:${SANDBOX_GROUP}):" <<<"$(getfacl -R -p -- "$1/.git" 2>/dev/null)"
    }
    git_modes_withheld() {  # git_modes_withheld <dir>: directories 2750 or 750, no path with group write or other bits
        [[ -z "$(find "$1/.git" -type d ! -perm 2750 ! -perm 750 -print -quit)" ]] \
            && [[ -z "$(find "$1/.git" -perm /g=w,o=rwx -print -quit)" ]]
    }
    expect "the declined .git is withheld from the agent"            git_withheld "${R}/new-nogit"
    # The file runs under 022 (its header); runuser hands the CLI this shell's umask.
    cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${R}/new-nogit-022"
    expect "under a 022 umask the declined create exits 0"           rc_is 0
    expect "and its .git is withheld from the agent"                 git_withheld "${R}/new-nogit-022"
    expect "and the mode bits under .git hold no group write or other bits" git_modes_withheld "${R}/new-nogit-022"
    local um
    for um in 002 000 077; do
        umask "${um}"; cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${R}/new-nogit-${um}"; umask 022
        expect "under a ${um} umask the declined create exits 0"     rc_is 0
        expect "and its .git is withheld from the agent"             git_withheld "${R}/new-nogit-${um}"
        expect "and the mode bits under .git hold no group write or other bits" git_modes_withheld "${R}/new-nogit-${um}"
    done
    expect "and .git stays readable to its group, for a later share" test -z "$(find "${R}/new-nogit-077/.git" ! -perm -g=r -print -quit)"
    # The parent's default ACL also names the creating operator: the create strips every extended entry and the default
    # ACL under .git, so the mode bits alone decide who reads it. An entry for a third account stops the create
    # before git init, which the rows reading the new root hold.
    local sg_parent="${R}/sg-parent"
    mkdir -p "${sg_parent}"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${sg_parent}"; chmod 2770 "${sg_parent}"
    setfacl -m "d:g:${SANDBOX_GROUP}:rwx,d:u:${PROJECTS_USER}:r-x" "${sg_parent}"
    git_acl_stripped() {  # git_acl_stripped <dir>: no named entry and no default entry under .git
        ! grep -qE '^(default:|(user|group):[^:])' <<<"$(getfacl -R -p -- "$1/.git" 2>/dev/null)"
    }
    cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${sg_parent}/new"
    expect "under a setgid parent in the sandbox group the declined create exits 0" rc_is 0
    expect "control: the new tree takes the parent's group"          test "$(stat -c %G -- "${sg_parent}/new")" = "${SANDBOX_GROUP}"
    expect "control: the new tree inherits the parent's named entries" \
        bash -c 'grep -q "^user:$2:" <<<"$(getfacl -p -- "$1" 2>/dev/null)"' _ "${sg_parent}/new" "${PROJECTS_USER}"
    expect "control: the new tree holds its repository"              test -f "${sg_parent}/new/.git/HEAD"
    expect "and its .git is withheld from the agent"                 git_withheld "${sg_parent}/new"
    expect "and .git carries no named or default ACL entry"         git_acl_stripped "${sg_parent}/new"
    expect "and the mode bits under .git hold no group write or other bits" git_modes_withheld "${sg_parent}/new"
    # The boundary half, read by the kernel as the sandbox account: it reads the README in the tree it can enter, and is
    # refused the declined .git.
    sandbox_reads() { runuser -u "${SANDBOX_USER}" -- cat -- "$1" >/dev/null 2>&1; }
    sandbox_refused() { ! sandbox_reads "$1"; }
    expect "control: the sandbox account reads the new tree's README" sandbox_reads "${sg_parent}/new/README.md"
    expect "the sandbox account is refused the declined .git"        sandbox_refused "${sg_parent}/new/.git/HEAD"

    # The operators group's entry, which the layout grants on the clone area, is passed over on a path under that area
    # alone (ai_tools_project_permissions__get_exempt_group_id). Under a parent outside the area whose default ACL holds
    # it, the create reads the new root while it is 0700 and stops before git init, removing the directory;
    # under a parent inside the real clone area, the same entry is passed over and the create goes on, its root read
    # back holding the entry masked, so a root that did not inherit it cannot read as one the reading passed over.
    ops_gid="$(getent group ai-ops 2>/dev/null | cut -d: -f3)"
    ops_root_masked() {  # ops_root_masked <dir>: the operators group's entry, rwx with r-x in effect
        grep -qE "^group:${ops_gid}:rwx[[:space:]]+#effective:r-x" <<<"$(getfacl -p -n -- "$1" 2>/dev/null)"
    }
    local ops_parent="${R}/ops-parent" ops_before
    mkdir -p "${ops_parent}"; chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${ops_parent}"; chmod 2770 "${ops_parent}"
    setfacl -m "d:g:${SANDBOX_GROUP}:rwx,d:g:ai-ops:rwx" "${ops_parent}"
    ops_before="$(sha "${AL}")"
    cli_stub_reset; drive cli ai-tools.projects.create "${ops_parent}/new"
    assert_msg MSG-V8K9 "${out}" "outside the clone area, the operators group's inherited entry stops the create"
    expect "that stop exits 1"                                       rc_is 1
    expect "that stop removes the directory it made"                 test ! -e "${ops_parent}/new"
    expect "that stop leaves the registry byte-identical"            test "$(sha "${AL}")" = "${ops_before}"
    ops_no_grant() { ! cli_called ai-tools-setgid && ! cli_called ai-tools-setfacl; }
    expect "that stop reaches neither grant helper"                  ops_no_grant
    local ops_area=/var/opt/ai-tools/sandbox-projects ops_area_parent=""
    if [[ ! -d "${ops_area}" ]]; then
        skip "the create under the clone area" "no clone area at ${ops_area}"
    elif ! runuser -u "${PROJECTS_USER}" -- test -w "${ops_area}"; then
        skip "the create under the clone area" "${PROJECTS_USER} does not write ${ops_area}: not in ai-ops on this host"
    else
        mk_fixture_dir ops_area_parent "${ops_area}" cli-create-area
        chown "${PROJECTS_USER}:${SANDBOX_GROUP}" "${ops_area_parent}"; chmod 2770 "${ops_area_parent}"
        cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${ops_area_parent}/new"
        expect "inside the clone area: the new root holds the operators group's entry masked" \
            ops_root_masked "${ops_area_parent}/new"
        expect "inside the clone area, the create over the same masked entry exits 0" rc_is 0
        expect "and the claim's walk is asked for the new root"       cli_called ai-tools-setfacl "${ops_area_parent}/new$"
        expect "and the registry holds the new root"                  st_is "${ops_area_parent}/new" enabled
    fi
    # The create reads the new root's ACL while it is 0700, ahead of git init: under a parent whose default ACL names
    # another account, the entry the 0750 would bring into effect in part (rwx, of which r-x) and the one it would bring
    # into effect whole (r-x) each stop the create, as does an ACL a stubbed getfacl does not read, and a `--for`
    # create, read with the target as the owner, stops on an entry naming the invoker. Each stop exits 1
    # with the directory gone, no README, no .git, no registry line and no helper call that grants. The parent
    # without the entry is the control.
    local cr_parent="${R}/create-reading" cr_case cr_before cr_unread_bin="${R}/getfacl-unread-bin"
    mkdir -p "${cr_parent}" "${cr_unread_bin}"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${cr_parent}"; chmod 0755 "${cr_parent}"
    printf '#!/bin/sh\nfor a in "$@"; do last="$a"; done\ncase "$last" in *new-unread) exit 1 ;; esac\nexec %s "$@"\n' \
        "$(type -P getfacl)" > "${cr_unread_bin}/getfacl"
    chmod 0755 "${cr_unread_bin}" "${cr_unread_bin}/getfacl"
    cr_stopped() {  # cr_stopped <dir>: the stop's state -- no directory, and no grant helper reached
        [[ ! -e "$1" ]] && ! cli_called ai-tools-setgid && ! cli_called ai-tools-setfacl && ! cli_called ai-tools-safedir
    }
    for cr_case in "rwx:read, write and execute" "r-x:read and execute"; do
        setfacl -b "${cr_parent}"; setfacl -m "d:u:65533:${cr_case%%:*}" "${cr_parent}"
        seed; cr_before="$(sha "${AL}")"
        cli_stub_reset; drive cli ai-tools.projects.create "${cr_parent}/new-${cr_case%%:*}"
        assert_msg MSG-V8K9 "${out}" "an inherited entry ${cr_case%%:*} stops the create"
        expect "that stop exits 1 (${cr_case%%:*})"                   rc_is 1
        expect "the directory is gone, and no grant helper ran (${cr_case%%:*})" cr_stopped "${cr_parent}/new-${cr_case%%:*}"
        expect "the registry is byte-identical (${cr_case%%:*})"      test "$(sha "${AL}")" = "${cr_before}"
        expect "the stop names the parent (${cr_case%%:*})"           out_line_has_text "Parent directory:" "${cr_parent}"
        expect "and the permissions the entry would gain (${cr_case%%:*})" \
            out_has_text "would give this account ${cr_case#*:} permission"
        expect "it does not name a command that changes the ACL (${cr_case%%:*})" out_lacks_text "setfacl"
    done
    setfacl -b "${cr_parent}"
    RUN_EXTRA_ENV=(PATH="${cr_unread_bin}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed; cli_stub_reset; drive cli ai-tools.projects.create "${cr_parent}/new-unread"
    assert_msg MSG-H8K4 "${out}" "a new root whose ACL does not read stops the create"
    expect "that stop exits 1"                                       rc_is 1
    expect "the directory is gone, and no grant helper ran"          cr_stopped "${cr_parent}/new-unread"
    RUN_EXTRA_ENV=()
    setfacl -m "d:u:$(id -u "${PROJECTS_USER}"):rwx" "${cr_parent}"
    seed_for; cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${cr_parent}/new-for"
    assert_msg MSG-V8K9 "${out}" "create --for, read with the target as the owner, stops on the invoker's inherited entry"
    expect "that stop exits 1"                                       rc_is 1
    expect "the directory is gone, and no grant helper ran"          cr_stopped "${cr_parent}/new-for"
    expect "the target's registry holds no line for it"              test "$(st_for "${cr_parent}/new-for")" = absent
    # The read of the new root and the removal of a stopped one run as the target on a `--for` run, so a caller sudo
    # does not let run getfacl, rmdir or stat as the target is refused before the snapshot and the mkdir.
    local cr_command
    for cr_command in getfacl rmdir stat; do
        seed_for; cli_stub_reset; cli_stub_no_grant "${cr_command}"
        drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${cr_parent}/new-runas-${cr_command}"
        assert_msg MSG-Z6Q6 "${out}" "create --for without a grant to run ${cr_command} as the target is refused"
        expect "that refusal exits 1 (${cr_command})"                rc_is 1
        expect "before the mkdir (${cr_command})"                    test ! -e "${cr_parent}/new-runas-${cr_command}"
        expect "and before the snapshot, with no helper called (${cr_command})" cli_log_empty
    done
    setfacl -b "${cr_parent}"
    seed; cli_stub_reset; drive cli_tty 'n\n' ai-tools.projects.create "${cr_parent}/new-plain"
    expect "control: the same parent without the entry creates and claims as before" rc_is 0
    expect "control: and the claim's walk runs"                      cli_called ai-tools-setfacl "${cr_parent}/new-plain$"
    rm -rf "${cr_parent}"
    rm -rf "${sg_parent}" "${ops_parent}" "${R}"/new-nogit-{022,002,000,077}
    # A claim that stops after the create's mkdir: a failed safe.directory step, which no terminal declines to go past,
    # ends the run 1 with the directory in place, and the run names it and the claim that finishes it.
    cli_stub_reset; cli_stub_fail ai-tools-safedir
    drive cli ai-tools.projects.create "${R}/new-stopped"
    expect "a create whose claim stops after the mkdir exits 1"       rc_is 1
    expect "the directory stays"                                      test -d "${R}/new-stopped"
    expect "the run names the tree it left under its code"            out_has_text MSG-S3U5
    expect "and the claim that finishes it"                           out_has_text "atr projects claim ${R}/new-stopped"
    cli_stub_reset; drive cli ai-tools.projects.create "${R}/new-done"
    expect "control: a create that completes does not name a tree left" out_lacks_text MSG-S3U5
    cli_stub_reset; drive cli ai-tools.projects.create "${R}/pa"
    expect "create refuses an existing path"                          rc_not0
    expect "the refused create reaches no helper"                     cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.create "${R}/nope/x"
    expect "create refuses a missing parent"                          rc_not0
    expect "create does not manufacture the parent"                   test ! -e "${R}/nope"
    cli_stub_reset; drive cli ai-tools.projects.create "$(f yes)" "${R}/new2"
    expect "create takes no options"                                  rc_not0
    expect "the refused create makes nothing"                         test ! -e "${R}/new2"
    # A registry line the writer cannot write back would fail the claim's registry write after the directory, its
    # repository and its README exist, so the create refuses before the mkdir.
    seed "@ ${R}/pa" "@ ${R}/cq\"q'q"
    expect "the registry holding the unrenderable line validates"     ai_tools_conf__validate_registry "${AL}" current
    drive cli ai-tools.projects.create "${R}/new3"
    expect "create over an unrenderable line exits non-zero"          rc_not0
    expect "that refusal names the line under its code"               out_has_text MSG-A5Y2
    expect "the refused create makes no directory"                    test ! -e "${R}/new3"
    expect "the refused create reaches no helper"                     cli_log_empty

    # ── D. Unclaim ────────────────────────────────────────────────────────────────────
    section "ai-tools.projects.unclaim"
    seed "@ ${R}/pa" "@ ${R}/pb" "@ ${R}/pc" "@ ${R}/pd" "@ ${R}/pg" "@ ${R}/parent/p1" "@ ${R}/parent/p2"
    seed_gc "${R}/pa" "${R}/pb" "${R}/pc" "${R}/pd" "${R}/pg"
    drive cli ai-tools.projects.unclaim "${R}/pa"
    expect "unclaim without --yes declines at the confirm"            rc_not0
    expect "the declined unclaim leaves the entry"                    st_is "${R}/pa" enabled
    expect "the declined unclaim reaches no helper"                   cli_log_empty

    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pa"
    expect "unclaim --yes hands the tree back to the invoker's group" cli_called ai-tools-unclaim "^${R}/pa${T}${PROJECTS_GROUP}$"
    expect "unclaim --yes drops the entry"                            st_is "${R}/pa" absent
    expect "unclaim --yes drops safe.directory"                       cli_called ai-tools-safedir "^$(printf -- '--remove')${T}${R}/pa$"
    expect "the safe.directory entry is gone"                         gc_lacks "${R}/pa"

    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "$(f group)" "${FOR_GROUP}" "${R}/pb"
    expect "unclaim --group names the hand-back group"                cli_called ai-tools-unclaim "^${R}/pb${T}${FOR_GROUP}$"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "$(f group)=${FOR_GROUP}" "${R}/pc"
    expect "unclaim --group=<group> is the same option"               cli_called ai-tools-unclaim "^${R}/pc${T}${FOR_GROUP}$"
    # `-g` is an option spelling in either form: the CLI rewrites it to `--group` wherever it stands and notices.
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "$(f group.short)" "${FOR_GROUP}" "${R}/pg"
    expect "unclaim -g names the hand-back group as --group does"     cli_called ai-tools-unclaim "^${R}/pg${T}${FOR_GROUP}$"
    assert_msg MSG-W3W8 "${out}" "unclaim -g notices the preferred form in either spelling"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "$(f full)" "${R}/pd"
    expect "unclaim --full asks the helper for the skipped trees"     cli_called ai-tools-unclaim "^${R}/pd${T}[^${T}]+${T}$(f full)$"

    # The label reversal's statuses. The rows run with a getenforce that reports SELinux enforcing, so the CLI reaches
    # the relabel step, and the stubbed helper exits with each status the CLI reads; the same unclaim with the helper
    # succeeding is the control.
    local selinux_on="${R}/selinux-on-bin"
    mkdir -p "${selinux_on}" "${R}/pe"
    printf '#!/bin/sh\necho Enforcing\n' > "${selinux_on}/getenforce"
    chmod 0755 "${selinux_on}" "${selinux_on}/getenforce"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pe"
    RUN_EXTRA_ENV=(PATH="${selinux_on}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed "@ ${R}/pe"; drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pe"
    expect "control: with SELinux on, unclaim reverts the label and exits 0" rc_is 0
    expect "the label reversal reaches the relabel helper"            cli_called ai-tools-relabel "^--remove${T}${R}/pe$"
    # 5: no label to apply on this host, so the unclaim is complete; 4: the revert left hardlinked paths,
    # which the helper lists; 6: the tree walker could not run, so no path was reverted and the helper's re-run is
    # printed. Each of 4 and 6 ends the unclaim non-zero after the hand-back and the registry reversal.
    seed "@ ${R}/pe"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 5
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pe"
    expect "an unclaim whose relabel helper exits 5 exits 0"          rc_is 0
    expect "that unclaim names the label not applicable on this host" out_has_text "SELinux label: not applicable on this host"
    expect "that unclaim hands the tree back"                         cli_called ai-tools-unclaim "^${R}/pe${T}"
    expect "that unclaim drops the entry"                             st_is "${R}/pe" absent
    seed "@ ${R}/pe"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 4
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pe"
    expect "an unclaim whose revert left hardlinked paths exits non-zero" rc_not0
    expect "that unclaim says some labels could not be reverted" out_has_text "Some SELinux labels could not be reverted"
    expect "that unclaim does not print a revert to run"              out_lacks_text "ai-tools-relabel --remove"
    expect "that unclaim says the entry was removed"                  out_has_text "Removed ${R}/pe from "
    expect "that unclaim does not say what can launch there"          out_lacks_text "no session can launch"
    expect "that unclaim still hands the tree back"                   cli_called ai-tools-unclaim "^${R}/pe${T}"
    expect "that unclaim still drops the entry"                       st_is "${R}/pe" absent
    seed "@ ${R}/pe"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 6
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pe"
    expect "an unclaim whose tree walker could not run exits non-zero" rc_not0
    expect "that unclaim says the walker could not run"               out_has_text "the tree walker could not run"
    expect "that unclaim prints the helper's re-run"                  out_has_text "ai-tools-relabel --remove ${R}/pe"
    expect "that unclaim does not read as a partial revert"           out_lacks_text "Some SELinux labels could not be reverted"
    expect "that unclaim says the entry was removed"                  out_has_text "Removed ${R}/pe from "
    expect "that unclaim says the revert did not complete"            out_has_text "The SELinux label revert did not complete"
    expect "that close names the retry it means"                      out_has_text "run the ai-tools-relabel --remove command shown above"
    expect "that unclaim does not say what can launch there"          out_lacks_text "no session can launch"
    expect "that unclaim still hands the tree back"                   cli_called ai-tools-unclaim "^${R}/pe${T}"
    expect "that unclaim still drops the entry"                       st_is "${R}/pe" absent
    # A safe.directory removal that fails prints a command of its own after the revert's, so the close names the one it
    # means.
    seed "@ ${R}/pe"; seed_gc "${R}/pe"; cli_stub_reset
    cli_stub_fail_status ai-tools-relabel 6; cli_stub_fail ai-tools-safedir
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pe"
    expect "an unclaim whose revert and safe.directory removal fail exits non-zero" rc_not0
    expect "it prints the revert's command"                           out_has_text "ai-tools-relabel --remove ${R}/pe"
    expect "it prints the safe.directory removal's command"           out_has_text "ai-tools-safedir --remove ${R}/pe"
    expect "its close names the revert's command as the one to run"   out_has_text "run the ai-tools-relabel --remove command shown above"
    expect "it still drops the entry"                                 st_is "${R}/pe" absent
    # A project nested in another one stays covered by the enclosing entry once its own is dropped, and a batch
    # over an ancestor closes each project by itself, so neither close says what can launch.
    local relabel_exit_status
    for relabel_exit_status in 4 6; do
        seed "@ ${R}/parent" "@ ${R}/parent/p1"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel "${relabel_exit_status}"
        drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/parent/p1"
        expect "a nested unclaim over relabel status ${relabel_exit_status} exits non-zero" rc_not0
        expect "it drops the nested entry"                            st_is "${R}/parent/p1" absent
        expect "control: the enclosing entry stays enabled"           st_is "${R}/parent" enabled
        expect "it says the nested entry was removed"                 out_has_text "Removed ${R}/parent/p1 from "
        expect "it does not say that no session can launch there"     out_lacks_text "no session can launch"
    done
    seed "@ ${R}/parent/p1" "@ ${R}/parent/p2"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 6
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/parent"
    expect "an ancestor unclaim over a failed revert exits non-zero"  rc_not0
    expect "it says the first project's entry was removed"            out_has_text "Removed ${R}/parent/p1 from "
    expect "it says the second project's entry was removed"           out_has_text "Removed ${R}/parent/p2 from "
    expect "it does not say that no session can launch at either"     out_lacks_text "no session can launch"
    RUN_EXTRA_ENV=()

    # A hand-back that did not run leaves the entry disabled rather than dropped, so the unclaim that completes
    # the reversal has a line to resolve the owner through.
    seed "@ ${R}/pa"; cli_stub_fail ai-tools-unclaim
    drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/pa"
    expect "an unclaim whose hand-back failed exits non-zero"         rc_not0
    expect "the hand-back was attempted"                              cli_called ai-tools-unclaim "^${R}/pa${T}"
    expect "that unclaim disables the entry instead of dropping it"   st_is "${R}/pa" disabled

    # No option chooses what becomes of the entry; `--keep-entry` is written as typed, since no key spells it.
    seed "@ ${R}/pa"; drive cli ai-tools.projects.unclaim --keep-entry "${R}/pa"
    expect "unclaim refuses --keep-entry as an unknown option, exit 2, no helper" quiet_rc 2
    expect "the refused unclaim leaves the entry"                     st_is "${R}/pa" enabled
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f dry-run)" "${R}/pa"
    expect "--dry-run without --force is refused with exit 1"         rc_is 1
    assert_msg MSG-Y8U7 "${out}" "that refusal carries its code"
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f dry-run)" "$(f yes)" "${R}/pa"
    expect "control: --dry-run --yes is refused ahead of it, with exit 2, no helper" quiet_rc 2
    assert_msg MSG-P4D2 "${out}" "that refusal is the conflicting options' own"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f yes)" "${R}/pa"
    expect "--force on a registered project is refused"               rc_not0
    expect "the refused --force reaches no helper"                    cli_log_empty
    expect "the refused --force leaves the entry"                     st_is "${R}/pa" enabled

    cli_stub_reset; drive cli ai-tools.projects.unclaim "${R}/unreg"
    expect "an unregistered tree with residue is reported, not acted on" quiet_rc 0
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f dry-run)" "${R}/unreg"
    expect "--force --dry-run previews and applies nothing"           quiet_rc 0
    expect "the preview leaves the fingerprint in place"              test "$(stat -c %G "${R}/unreg")" = "${SANDBOX_GROUP}"
    for pair in "dry-run yes" "yes dry-run" "dry-run yes.short"; do
        read -r k1 k2 <<< "${pair}"
        cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f "${k1}")" "$(f "${k2}")" "${R}/unreg"
        expect "unclaim refuses $(f "${k1}") $(f "${k2}") with exit 2, no helper" quiet_rc 2
    done
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "${R}/unreg"
    expect "--force without --yes declines at the confirm"            rc_not0
    expect "the declined --force reaches no helper"                   cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f yes)" "${R}/unreg"
    expect "--force --yes normalizes the tree through the helper's unlisted mode" cli_called ai-tools-unclaim "^${R}/unreg${T}${PROJECTS_GROUP}${T}--unlisted$"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f yes)" "$(f full)" "${R}/unreg"
    expect "--force --full reaches the skip-listed residue too"       cli_called ai-tools-unclaim "^${R}/unreg${T}${PROJECTS_GROUP}${T}--unlisted${T}$(f full)$"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" "$(f yes)" "${R}/plain"
    expect "--force on a tree with no residue is refused"             rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty

    seed "@ ${R}/parent/p1" "@ ${R}/parent/p2"
    drive cli ai-tools.projects.unclaim "${R}/parent"
    expect "an ancestor unclaim without --yes declines"               rc_not0
    expect "the declined ancestor unclaim reaches no helper"          cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/parent"
    expect "an ancestor unclaim --yes unclaims every project under it" test "$(cli_call_count ai-tools-unclaim)" -eq 2
    expect "both nested entries are dropped"                          test "$(st "${R}/parent/p1")" = absent -a "$(st "${R}/parent/p2")" = absent
    seed "@ ${R}/hold"; drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/hold/inner"
    expect "a path inside a project is refused"                       rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    expect "the enclosing entry is untouched"                         st_is "${R}/hold" enabled

    # ── E. Remove ─────────────────────────────────────────────────────────────────────
    section "ai-tools.projects.remove.inplace"
    mkdir -p "${R}/rm1" "${R}/rm2" "${R}/rm3" "${R}/rmp/nested" "${R}/rmcd/sub" "${R}/rmcd2"
    ln -s "${R}/rmcd2" "${R}/rmcd-link"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/rm1" "${R}/rm2" "${R}/rm3" "${R}/rmp" "${R}/rmcd" "${R}/rmcd2"
    seed "@ ${R}/rm1" "% ${R}/rm2" "@ ${R}/rm3" "@ ${R}/rmp" "@ ${R}/rmp/nested" "@ ${R}/rmcd" "@ ${R}/rmcd2"
    seed_gc "${R}/rm1" "${R}/rm2"
    drive cli ai-tools.projects.remove.inplace "${R}/rm1"
    expect "remove without --yes declines at the confirm"             rc_not0
    expect "the declined remove leaves the tree"                      test -d "${R}/rm1"
    expect "the declined remove reaches no helper"                    cli_log_empty
    cli_stub_reset; drive cli_in "${R}/rm1" ai-tools.projects.remove.inplace
    expect "remove without a path is a rejected command line"         rc_is 2
    expect "the pathless remove leaves the tree"                      test -d "${R}/rm1"
    expect "the pathless remove reaches no helper"                    cli_log_empty
    cli_stub_reset; drive cli_in "${R}/rm1" ai-tools.projects.remove.inplace "$(f yes)"
    expect "remove --yes without a path is refused"                   rc_is 2
    expect "the refused remove leaves the tree"                       test -d "${R}/rm1"
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm1"
    expect "remove --yes <path> deletes the tree"                     test ! -e "${R}/rm1"
    expect "remove --yes drops the entry"                             st_is "${R}/rm1" absent
    expect "remove --yes drops safe.directory"                        cli_called ai-tools-safedir "^--remove${T}${R}/rm1$"
    expect "remove does not run the filesystem hand-back"             not_called ai-tools-unclaim
    expect "a removal run from outside the tree does not name cd"     out_lacks_text "cd somewhere else"
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm2"
    expect "a disabled entry authorizes its removal"                  test ! -e "${R}/rm2"
    expect "the disabled line goes with the tree"                     st_is "${R}/rm2" absent
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f force)" "${R}/rm3"
    expect "remove has no --force"                                    rc_not0
    expect "the refused remove leaves the tree"                       test -d "${R}/rm3"
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/plain"
    expect "remove refuses an unregistered path"                      rc_not0
    expect "the unregistered tree stands"                             test -d "${R}/plain"
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rmp"
    expect "remove refuses an entry containing another claimed project" rc_not0
    expect "the containing tree stands"                               test -d "${R}/rmp/nested"
    expect "that refusal reaches no helper"                           cli_log_empty
    # The CLI cannot change its parent shell's directory, so a removal run from inside the tree names `cd`:
    # from a subdirectory, and from the tree reached through a symlink, which the canonical current directory resolves.
    # The rm1 removal, run from outside, is the control.
    cli_stub_reset; drive cli_in "${R}/rmcd/sub" ai-tools.projects.remove.inplace "$(f yes)" "${R}/rmcd"
    expect "a removal run from inside the tree deletes it"            test ! -e "${R}/rmcd"
    expect "and names cd"                                             out_has_text "cd somewhere else"
    cli_stub_reset; drive cli_in "${R}/rmcd-link" ai-tools.projects.remove.inplace "$(f yes)" "${R}/rmcd2"
    expect "a removal run from the tree through a symlink deletes it" test ! -e "${R}/rmcd2"
    expect "and names cd"                                             out_has_text "cd somewhere else"
    # The label reversal's statuses, with SELinux reported enforcing as in the unclaim rows.
    RUN_EXTRA_ENV=(PATH="${R}/selinux-on-bin:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    # 5: no label to apply on this host, so the removal completes; 4: the revert left hardlinked paths, 6: the tree
    # walker could not run, and 1: the revert failed, each a cleanup step the removal counts while it deletes the tree.
    # The trees for 4, 6 and 1 each hold a file with a second name outside them, which the removal reads
    # before the deletion and names after it by inode and mount; rm4n, status 4 over a tree with no hardlink, is
    # the control.
    mkdir -p "${R}/rm5" "${R}/rm4" "${R}/rm6" "${R}/rm1h" "${R}/rm4n" "${R}/rm-outside"
    local tree_kind
    local -A expected_inventory_find=()
    for tree_kind in rm4 rm6 rm1h; do
        printf 'linked\n' > "${R}/${tree_kind}/linked"
        ln "${R}/${tree_kind}/linked" "${R}/rm-outside/${tree_kind}-linked"
        expected_inventory_find[${tree_kind}]="      sudo find $(LC_ALL=C printf '%q' "$(stat -c %m -- "${R}/${tree_kind}")") -xdev -inum $(stat -c %i -- "${R}/${tree_kind}/linked") -ls"
    done
    printf 'plain\n' > "${R}/rm4n/plain"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/rm5" "${R}/rm4" "${R}/rm6" "${R}/rm1h" "${R}/rm4n" "${R}/rm-outside"
    expect "setup: the trees for 4, 6 and 1 each hold a file whose second name is outside them" \
        test "$(stat -c %h -- "${R}/rm4/linked")" -eq 2 -a "$(stat -c %h -- "${R}/rm6/linked")" -eq 2 \
             -a "$(stat -c %h -- "${R}/rm1h/linked")" -eq 2 -a "$(stat -c %h -- "${R}/rm4n/plain")" -eq 1
    seed "@ ${R}/rm5"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 5
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm5"
    expect "a removal whose relabel helper exits 5 exits 0"           rc_is 0
    expect "that removal names the label not applicable on this host" out_has_text "SELinux label: not applicable on this host"
    expect "that removal deletes the tree"                            test ! -e "${R}/rm5"
    expect "that removal drops the entry"                             st_is "${R}/rm5" absent
    seed "@ ${R}/rm4"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 4
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm4"
    expect "a removal whose revert left hardlinked paths exits non-zero" rc_not0
    expect "that removal names the paths' other names"                out_has_text "a hardlinked path's other names outside it keep its current type"
    expect "that removal names the file's inventory"                  out_has_line MSG-S6J8
    expect "that removal prints the find over the file's mount and inode" out_has_line "${expected_inventory_find[rm4]}"
    expect "that removal does not print a revert to re-run"           out_lacks_text "ai-tools-relabel --remove"
    expect "that removal still deletes the tree"                      test ! -e "${R}/rm4"
    expect "that removal drops the entry"                             st_is "${R}/rm4" absent
    expect "the file's name outside the tree stands"                  test -f "${R}/rm-outside/rm4-linked"
    seed "@ ${R}/rm4n"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 4
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm4n"
    expect "control: a removal at 4 over a tree with no hardlink exits non-zero" rc_not0
    expect "control: that removal prints no inventory"                out_lacks_text "MSG-S6J8"
    expect "control: that removal prints no find by inode"            out_lacks_text "-xdev -inum"
    expect "control: that removal deletes the tree"                   test ! -e "${R}/rm4n"
    seed "@ ${R}/rm6"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 6
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm6"
    expect "a removal whose tree walker could not run exits non-zero" rc_not0
    expect "that removal says the walker could not run"               out_has_text "the tree walker could not run"
    expect "that removal does not print a revert to re-run"           out_lacks_text "ai-tools-relabel --remove"
    expect "that removal names the file's inventory"                  out_has_line MSG-S6J8
    expect "that removal prints the find over the file's mount and inode" out_has_line "${expected_inventory_find[rm6]}"
    expect "that removal still deletes the tree"                      test ! -e "${R}/rm6"
    expect "that removal drops the entry"                             st_is "${R}/rm6" absent
    # A walk that skipped a hardlink and also failed on an entry exits 1, and a removal reads the failure as a revert
    # that did not complete: the inventory names the file, beside the re-run the failed step prints.
    seed "@ ${R}/rm1h"; cli_stub_reset; cli_stub_fail_status ai-tools-relabel 1
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/rm1h"
    expect "a removal whose revert failed exits non-zero"             rc_not0
    expect "that removal names the file's inventory"                  out_has_line MSG-S6J8
    expect "that removal prints the find over the file's mount and inode" out_has_line "${expected_inventory_find[rm1h]}"
    expect "that removal still prints the re-run for the rules the step left" out_has_text "ai-tools-relabel --remove ${R}/rm1h"
    expect "that removal still deletes the tree"                      test ! -e "${R}/rm1h"
    expect "that removal drops the entry"                             st_is "${R}/rm1h" absent
    RUN_EXTRA_ENV=()

    # ── F. Enable and disable ─────────────────────────────────────────────────────────
    section "ai-tools.projects.disable / ai-tools.projects.enable"
    seed "@ ${R}/pa" "@ ${R}/hold" "@ ${R}/hold/inner"
    drive cli ai-tools.projects.disable "${R}/pa"
    expect "disable writes '%' on the entry"                          st_is "${R}/pa" disabled
    expect "disable is a registry edit alone"                         cli_log_empty
    drive cli ai-tools.projects.enable "${R}/pa"
    expect "enable restores the entry"                                st_is "${R}/pa" enabled
    expect "enable is a registry edit alone"                          cli_log_empty
    drive cli ai-tools.projects.disable "${R}/hold/inner"
    expect "disable writes '%' on a project nested in a listed one"   rc_is 0
    expect "the nested entry reads as disabled"                       st_is "${R}/hold/inner" disabled
    expect "the enclosing entry stays listed"                         st_is "${R}/hold" enabled
    drive cli ai-tools.projects.enable "${R}/hold/inner"
    expect "enable lifts the nested '%'"                              st_is "${R}/hold/inner" enabled
    drive cli ai-tools.projects.enable "${R}/plain"
    expect "enable refuses a path with no entry"                      rc_not0
    expect "enable invents no entry"                                  st_is "${R}/plain" absent
    drive cli ai-tools.projects.disable "$(f yes)" "${R}/pa"
    expect "disable takes no options"                                 rc_not0

    # ── G. Acting for another operator ────────────────────────────────────────────────
    section "--for"
    seed "@ ${R}/pa"; seed_for "@ ${R}/for1"
    inv_before="$(sha "${AL}")"
    for order in "lead" "trail"; do
        cli_stub_reset
        if [[ "${order}" == lead ]]; then drive cli_flag_first ai-tools.projects.list "$(f for)" "${FOR_USER}"
        else drive cli ai-tools.projects.list "$(f for)" "${FOR_USER}"; fi
        expect "the listing --for reads the target's registry (${order}ing flag)" cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--print$"
    done
    expect "--for leaves the invoker's registry byte-identical"       test "$(sha "${AL}")" = "${inv_before}"
    # A `--for` listing's first sudo is the registry reader, so a caller without a grant for it is refused before any
    # sudo prompt; the control is the same listing with the grant, which reaches the snapshot.
    cli_stub_reset; cli_stub_no_grant ai-tools-allowlist
    drive cli ai-tools.projects.list "$(f for)" "${FOR_USER}"
    expect "the listing --for without a grant for the registry reader exits 1 before any helper" quiet_rc 1
    expect "and the refusal is read by its code" out_has_text MSG-R4J2
    cli_stub_reset; drive cli ai-tools.projects.list "$(f for)" "${FOR_USER}"
    expect "control: with the grant, the listing --for reaches the snapshot" cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--print$"
    # An audit without a grant names the journal's part of the trail, one query for each account that writes it, since
    # a query over a tag alone reads a line either one could have written.
    cli_stub_reset; cli_stub_no_grant ai-tools-audit
    drive cli ai-tools.audit
    expect "an audit without a grant for its helper exits 1 before any helper" quiet_rc 1
    expect "it says what root's query reads"                          out_has_text "What root recorded:"
    expect "it names the query for what root recorded, by root's uid" out_has_text "journalctl _UID=0 -p notice --since '7 days ago' | grep ai-tools"
    expect "it says what the sandbox account's query reads"           out_has_text "Warnings and launch refusals recorded by the sandbox account:"
    expect "it names the query for those warnings, by the sandbox account's uid" \
        out_has_text "journalctl -t ai-tools-run _UID=$(id -u "${SANDBOX_USER}") -p warning --since '7 days ago'"
    expect "it prints no journal query without a uid"                 test "$(grep -F journalctl <<< "${out}" | grep -cvF _UID=)" = 0
    # The removal a `--for` listing names for a stale entry edits the target's registry through the helper; an excluded
    # line keeps the sed form, since the helper's removal leaves an excluded line standing, and so does an entry
    # whose `realpath -m` the helper's backstop refuses, though its written path is not protected. An excluded line
    # under a directory the invoker cannot enter is unreadable rather than stale. Only a `--for` run reaches it:
    # the invoker's own gate refuses a file whose exclusion crosses a directory it cannot search, and the `--for` gate
    # reads the snapshot's grammar alone.
    mkdir -p "${R}/for-sealed"; chown root:root "${R}/for-sealed"; chmod 0700 "${R}/for-sealed"
    seed_for "@ ${R}/for1" "@ ${R}/for-gone" "! ${R}/for-excluded-gone" "! ${R}/for-sealed/inner" "@ /etc/for-missing/.."
    cli_stub_reset; drive cli ai-tools.projects.list "$(f for)" "${FOR_USER}"
    expect "a stale entry's removal under --for goes through the helper" out_has_text "ai-tools-allowlist --operator ${FOR_USER} --remove ${R}/for-gone"
    expect "a stale excluded line's removal under --for keeps the sed form" out_has_text "sudo -u ${FOR_USER} sed -i"
    expect "a stale entry the helper's backstop refuses is not given the helper's removal" out_lacks_text "--operator ${FOR_USER} --remove /etc/for-missing/.."
    expect "and keeps the sed form run as the target" out_line_has_text "sudo -u ${FOR_USER} sed -i" "for-missing"
    expect "an excluded line under a directory the invoker cannot enter is reported unreadable" out_has_text "cannot be read as ${PROJECTS_USER}"
    expect "and the target's own listing is named as the one that reads it" out_has_text "${FOR_USER}'s own atr projects reads it"
    seed_for "@ ${R}/for1"
    rmdir "${R}/for-sealed"

    cli_stub_reset; drive cli ai-tools.projects.disable "$(f for)" "${FOR_USER}" "${R}/for1"
    expect "disable --for edits the target's registry through the helper" cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--disable${T}${R}/for1$"
    expect "the target's entry is disabled"                           st_for_is "${R}/for1" disabled
    cli_stub_reset; drive cli ai-tools.projects.enable "$(f for)" "${FOR_USER}" "${R}/for1"
    expect "enable --for restores the target's entry"                 st_for_is "${R}/for1" enabled
    expect "--for leaves the invoker's registry byte-identical"       test "$(sha "${AL}")" = "${inv_before}"

    # The claim reads the tree as the target, through `sudo -u` (the shim logs it as `runas`). An owner-side read
    # that does not complete ends the claim 5 before any write: an `error` row naming the read, the registry
    # byte-identical, and no helper past the snapshot. The control is the same claim with the read answering.
    local for_sha; for_sha="$(sha "${FOR_AL}")"
    cli_stub_reset; cli_stub_fail runas:ai-tools
    drive cli_stdout ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f format)" tsv "$(f yes)" "${R}/for2"
    expect "a --for claim whose owner-side read fails exits 5"        rc_is 5
    expect "its error row names the read as its item"                 out_has_finding_item error inspect
    expect "that row carries the error code"                          out_has_text MSG-Q6X2
    expect "the failed read is noticed under its code"                err_has MSG-X7N2
    expect "the target's registry is byte-identical"                  test "$(sha "${FOR_AL}")" = "${for_sha}"
    expect "no helper is called past the snapshot" test -z "$(awk -F'\t' '$1 != "runas" && !($1 == "ai-tools-allowlist" && $NF == "--print")' "${CLI_STUB_LOG}")"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for2"
    expect "claim --for asks for the owner-side read as the target"   cli_called runas "^${FOR_USER}${T}${CLI}${T}projects${T}inspect${T}(.*${T})?--${T}${R}/for2$"
    expect "the owner-side read precedes the first helper the claim calls" before runas "${T}projects${T}inspect${T}" ai-tools-allowlist "--add"
    expect "claim --for writes the target's registry"                 cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--add${T}${R}/for2$"
    expect "the target's registry lists the project"                  st_for_is "${R}/for2" enabled
    expect "claim --for grants access through the helpers"            cli_called ai-tools-setgid "^${R}/for2$"
    expect "--for leaves the invoker's registry byte-identical"       test "$(sha "${AL}")" = "${inv_before}"
    # A project that is a subdirectory of an enclosing repository, with no .git of its own: the claim does not pin
    # core.filemode in that repository, plain or with `--for`. A project with a repository of its own is the control
    # that the pin is written. Each repository starts at core.filemode false, so a pin changes its config; the git calls
    # run as root over root-owned trees before the chown, and the read back is `--file`, as data.
    local encl="${R}/enclosing" encl_sha
    git init -q "${encl}"; git -C "${encl}" config core.filemode false
    git init -q "${encl}/sub-own"; git -C "${encl}/sub-own" config core.filemode false
    mkdir -p "${encl}/sub-plain" "${encl}/sub-for"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${encl}"; chown "${FOR_USER}:${FOR_GROUP}" "${encl}/sub-for"
    encl_sha="$(sha "${encl}/.git/config")"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${encl}/sub-plain"
    expect "a claim of a subdirectory of an enclosing repository exits 0" rc_is 0
    expect "and leaves the enclosing .git/config byte-identical"     test "$(sha "${encl}/.git/config")" = "${encl_sha}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f yes)" "${encl}/sub-for"
    expect "claim --for of such a subdirectory exits 0"              rc_is 0
    expect "and leaves the enclosing .git/config byte-identical"     test "$(sha "${encl}/.git/config")" = "${encl_sha}"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${encl}/sub-own"
    expect "control: a project with its own repository takes the core.filemode pin" \
        test "$(git config --file "${encl}/sub-own/.git/config" --get core.filemode)" = true
    expect "and the enclosing .git/config stays byte-identical"      test "$(sha "${encl}/.git/config")" = "${encl_sha}"
    # GIT_DIR in the invoker's environment, naming another repository the projects user can write: the claim pins
    # core.filemode in the project's own repository and leaves that one byte-identical. The setup check reads
    # the decoy's marker key through the variable as the projects user, so the variable does redirect that account's
    # git; the sub-own claim is the run without it.
    local decoy="${R}/gitdir-decoy" decoy_sha
    git init -q "${decoy}"; git -C "${decoy}" config core.filemode false; git -C "${decoy}" config test.marker decoy
    git init -q "${encl}/sub-gitdir"; git -C "${encl}/sub-gitdir" config core.filemode false
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${decoy}" "${encl}/sub-gitdir"
    decoy_sha="$(sha "${decoy}/.git/config")"
    expect "setup: GIT_DIR redirects the projects user's git to the decoy" \
        test "$(runuser -u "${PROJECTS_USER}" -- env GIT_DIR="${decoy}/.git" git -C "${encl}/sub-gitdir" config --local --get test.marker)" = decoy
    RUN_EXTRA_ENV=(GIT_DIR="${decoy}/.git")
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${encl}/sub-gitdir"
    RUN_EXTRA_ENV=()
    expect "a claim under GIT_DIR exits 0"                           rc_is 0
    expect "and pins core.filemode in the project's own repository" \
        test "$(git config --file "${encl}/sub-gitdir/.git/config" --get core.filemode)" = true
    expect "and leaves the repository GIT_DIR names byte-identical"  test "$(sha "${decoy}/.git/config")" = "${decoy_sha}"
    # GIT_CONFIG makes `git config --local` refuse, so a claim under it would not pin core.filemode; the CLI clears it.
    git init -q "${encl}/sub-gitconfig"; git -C "${encl}/sub-gitconfig" config core.filemode false
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${encl}/sub-gitconfig"
    RUN_EXTRA_ENV=(GIT_CONFIG="${decoy}/.git/config")
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${encl}/sub-gitconfig"
    RUN_EXTRA_ENV=()
    expect "a claim under GIT_CONFIG pins core.filemode in the project's own repository" \
        test "$(git config --file "${encl}/sub-gitconfig/.git/config" --get core.filemode)" = true
    expect "and leaves the file GIT_CONFIG names byte-identical"     test "$(sha "${decoy}/.git/config")" = "${decoy_sha}"
    # The .git question's headline follows the owner-side read's pristine reading: a claim of a repository
    # with no commits takes the no-history headline, and one with a commit, the control, the history-exposure headline.
    git init -q "${R}/git-fresh"
    git init -q "${R}/git-committed"
    git -C "${R}/git-committed" -c user.name=cli-flags -c user.email=cli-flags@example.invalid -c commit.gpgsign=false \
        commit -q --allow-empty -m "history"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${R}/git-fresh" "${R}/git-committed"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/git-fresh"
    expect "a claim of a repository with no commits asks under the no-history headline" \
        out_has_text "Git history: a new repository"
    expect "and not under the history-exposure headline"             out_lacks_text "git history exposure"
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f yes)" "${R}/git-committed"
    expect "control: a claim of a repository with a commit asks under the history-exposure headline" \
        out_has_text "git history exposure"
    # The reading a 0700 root refuses one account and allows its owner, made by the owner-side read itself: run
    # as the target over its own tree, and as the projects user over the same tree. Each run does not read a registry
    # or reach a helper, so it is the installed command alone, with a copy of the fixture operator.conf naming both
    # accounts. Both sit in the /tmp testdir, which both accounts traverse: on a host whose /tmp is noexec the other
    # fixtures live beside the projects user's home, which the target cannot enter. Neither needs an exec mount.
    local two="${TESTDIR}/two-account"
    not_as_projects_user() { ! runuser -u "${PROJECTS_USER}" -- "$@"; }
    chmod 0755 "${TESTDIR}"; mkdir -p "${two}"; chmod 0755 "${two}"
    install -m 0644 -o root -g root "${CONF}" "${two}/operator.conf"
    mkdir -p "${two}/closed"; git init -q "${two}/closed"; git -C "${two}/closed" config core.filemode false
    chown -R "${FOR_USER}:${FOR_GROUP}" "${two}/closed"; chmod 0700 "${two}/closed"
    inspect_as() {  # inspect_as <account> <dir> [option...]: the record stream ai-tools.projects.inspect prints as <account>
        local account="$1" dir="$2"; shift 2
        AI_TOOLS_CLI_SPELLING=collection cli_cmd ai-tools.projects.inspect || return 2
        runuser -u "${account}" -- env -i HOME=/ PATH=/usr/local/bin:/usr/bin:/bin \
            AI_TOOLS_OPERATOR_CONF="${two}/operator.conf" "${CLI}" "${CLI_ARGV[@]}" "$@" -- "${dir}" \
            < /dev/null 2> "${two}/stderr.${account}"
    }
    out="$(inspect_as "${FOR_USER}" "${two}/closed")" && rc=0 || rc=$?
    # A failed run names its refusal in the result line, so the reason is on the page.
    [[ "${rc}" -eq 0 ]] || out+=$'\n'"$(tail -n 3 "${two}/stderr.${FOR_USER}" 2>/dev/null)"
    expect "projects inspect as the target reads its 0700 tree's filemode" out_has_text "state${T}filemode${T}false"
    expect "and its .git, which is not normalized"                    out_has_text "state${T}git${T}true"
    expect "and completes the sealed-setgid scan, exit 0" test "${rc}" -eq 0 -a -n "$(grep -xF "scan${T}sealed-setgid${T}complete${T}" <<< "${out}")"
    out="$(inspect_as "${PROJECTS_USER}" "${two}/closed")" && rc=0 || rc=$?
    expect "as the projects user the same tree's filemode reads unknown" out_has_text "state${T}filemode${T}unknown"
    expect "and its .git reads unknown"                               out_has_text "state${T}git${T}unknown"
    expect "and the sealed-setgid scan is not made, exit 0" test "${rc}" -eq 0 -a -n "$(grep -xF "scan${T}sealed-setgid${T}not-made${T}" <<< "${out}")"
    # A drifted file in a tree whose root the sandbox group traverses and the projects user cannot: the drift record
    # carries the owner and mode as the target reads them, the reading the claim's listing prints.
    mkdir -p "${two}/drifted"; : > "${two}/drifted/shared"
    chown -R "${FOR_USER}:${FOR_GROUP}" "${two}/drifted"; chmod 0664 "${two}/drifted/shared"
    chgrp "${SANDBOX_GROUP}" "${two}/drifted"; chmod 2710 "${two}/drifted"
    out="$(inspect_as "${FOR_USER}" "${two}/drifted" --scan-group)" && rc=0 || rc=$?
    [[ "${rc}" -eq 0 ]] || out+=$'\n'"$(tail -n 3 "${two}/stderr.${FOR_USER}" 2>/dev/null)"
    expect "control: the projects user cannot enter that tree"       not_as_projects_user test -x "${two}/drifted"
    expect "projects inspect --scan-group as the target records the drift with the target's reading" \
        out_has_text "group-drift${T}${two}/drifted/shared${T}${FOR_USER}:${FOR_GROUP} 664${T}"
    rm -rf "${two}"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for2"
    expect "unclaim --for drops the target's entry through the helper" cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--remove${T}${R}/for2$"
    expect "the target's entry is gone"                               st_for_is "${R}/for2" absent
    # A registry removal the helper refuses ends the verb non-zero with the entry still listed (MSG-K8S2): the unclaim
    # after its hand-back, the remove before its deletion. The marker fails the helper's `--remove` call alone,
    # so the snapshot's `--print` still answers; each case's control is the same command without it.
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for2"
    cli_stub_reset; cli_stub_fail ai-tools-allowlist:--remove
    drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for2"
    expect "unclaim --for exits non-zero when the target's entry cannot be removed" rc_not0
    expect "that refusal carries its code"                            out_has_text MSG-K8S2
    expect "the target's entry is still listed"                       st_for_is "${R}/for2" enabled
    expect "the hand-back ran ahead of the registry step"             cli_called ai-tools-unclaim "^${R}/for2${T}"
    expect "the helper was asked to remove the entry"                 cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--remove${T}${R}/for2$"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for2"
    expect "control: the same unclaim --for drops the entry"          st_for_is "${R}/for2" absent
    # The removal's tree belongs to the projects user, since the shim runs the owner's steps as the invoker.
    mkdir -p "${R}/for3"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/for3"
    printf '%s\n' "@ ${R}/for3" >> "${FOR_AL}"
    seed_gc "${R}/for3"
    cli_stub_reset; cli_stub_fail ai-tools-allowlist:--remove
    drive cli ai-tools.projects.remove.inplace "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for3"
    expect "remove --for exits non-zero when the target's entry cannot be removed" rc_not0
    expect "that refusal carries its code"                            out_has_text MSG-K8S2
    expect "the tree is not deleted past the refused registry step"  test -d "${R}/for3"
    expect "the target's entry is still listed"                       st_for_is "${R}/for3" enabled
    expect "the safe.directory entry is not removed ahead of the refused registry step" not_called ai-tools-safedir
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for3"
    expect "control: the same remove --for deletes the tree"         test ! -e "${R}/for3"
    expect "control: and drops the target's entry"                    st_for_is "${R}/for3" absent
    expect "control: and its safe.directory entry"                    cli_called ai-tools-safedir "^--remove${T}${R}/for3$"
    # A deletion that leaves paths behind names the target as the account to finish it, with one deletion command,
    # the path in `%q`. A tree the owner cannot write is refused by the pre-flight before the registry step,
    # so the deletion is failed by an `rm` first on the CLI's PATH, matching its arguments as whole words, that refuses
    # the one path its target file names and runs the real `rm` for every other call. The path carries a space and its
    # line is written quoted.
    local rm_stub="${R}/rm-stub-bin"
    mkdir -p "${rm_stub}" "${R}/for 5/keep"; : > "${R}/for 5/keep/held"
    cat > "${rm_stub}/rm" <<EOF
#!/bin/bash
[[ "\$1" == -rf && "\$2" == -- && "\$3" == "\$(< "${rm_stub}/target")" ]] && exit 1
exec $(type -P rm) "\$@"
EOF
    chmod 0755 "${rm_stub}" "${rm_stub}/rm"
    printf '%s' "${R}/for 5" > "${rm_stub}/target"; chmod 0644 "${rm_stub}/target"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/for 5"
    printf '@ "%s"\n' "${R}/for 5" >> "${FOR_AL}"
    seed_gc "${R}/for 5"
    RUN_EXTRA_ENV=(PATH="${rm_stub}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for 5"
    RUN_EXTRA_ENV=()
    expect "remove --for whose deletion leaves paths behind exits non-zero" rc_not0
    expect "the target's entry was dropped ahead of the deletion"     st_for_is "${R}/for 5" absent
    expect "and its safe.directory entry"                             cli_called ai-tools-safedir "^--remove${T}${R}/for 5$"
    expect "and the entry is gone from the gitconfig"                 gc_lacks "${R}/for 5"
    expect "the paths the deletion left are still there"              test -e "${R}/for 5/keep/held"
    expect "the remedy names the target as the account to run it"     out_has_text "As ${FOR_USER}, run:"
    expect "the remedy is one deletion, the path in %q"               out_has_text "rm -rf $(LC_ALL=C printf '%q' "${R}/for 5")"
    expect "the report does not call the tree out of the agent's reach" out_lacks_text "out of the agent's reach"
    expect "and names no entry it is still under, there being none"   out_lacks_text "still authorizes"
    # The same report states what the label step did. A getenforce reporting SELinux enforcing puts the CLI on the label
    # step on any host; the stubbed relabel helper fails it, and the same removal with the helper succeeding is
    # the control. A failed reversal asks whether to go on, which no terminal declines, so the safe.directory step is
    # skipped and its entry stays. The path carries a space, so the relabel command printed with the failure is
    # the quoted one.
    local label_dir="${R}/lb 1" label_al_saved
    label_al_saved="$(cat "${AL}")"
    mkdir -p "${label_dir}/keep"; : > "${label_dir}/keep/held"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${label_dir}"
    printf '%s' "${label_dir}" > "${rm_stub}/target"
    RUN_EXTRA_ENV=(PATH="${R}/selinux-on-bin:${rm_stub}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed "@ \"${label_dir}\""; seed_gc "${label_dir}"; cli_stub_fail ai-tools-relabel
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${label_dir}"
    expect "a removal whose label reversal and deletion both failed exits non-zero" rc_not0
    expect "the label reversal reached the relabel helper"            cli_called ai-tools-relabel "^--remove${T}${label_dir}$"
    expect "the entry was dropped ahead of the deletion"              st_is "${label_dir}" absent
    expect "the paths the deletion left are still there"              test -e "${label_dir}/keep/held"
    expect "the report says the label step did not complete"          out_has_text "SELinux label step did not complete"
    expect "and does not say it completed"                            out_lacks_text "label step completed"
    expect "the relabel command printed with the failure is quoted"   out_has_text "--remove $(LC_ALL=C printf '%q' "${label_dir}")"
    expect "no terminal declines going on, so safe.directory stays"   gc_has "${label_dir}"
    seed "@ \"${label_dir}\""; seed_gc "${label_dir}"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${label_dir}"
    expect "control: the relabel succeeding, the removal still exits non-zero" rc_not0
    expect "control: the report says the label step completed"        out_has_text "SELinux label step completed"
    expect "control: and does not say it did not complete"            out_lacks_text "label step did not complete"
    # A project nested in an enabled project: the tree its failed deletion leaves stays launchable under the parent's
    # entry, and the report names that entry. With a disabled or excluded line covering the nested project
    # from an ancestor, the launch gate refuses there whatever entry encloses it, so the report names none.
    mkdir -p "${R}/nest/app/keep"; : > "${R}/nest/app/keep/held"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/nest"
    printf '%s' "${R}/nest/app" > "${rm_stub}/target"
    RUN_EXTRA_ENV=(PATH="${rm_stub}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed "@ ${R}/nest" "@ ${R}/nest/app"; seed_gc "${R}/nest" "${R}/nest/app"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/nest/app"
    expect "a nested removal whose deletion fails exits non-zero"     rc_not0
    expect "the nested project's entry was dropped"                   st_is "${R}/nest/app" absent
    expect "the enclosing project's entry stays"                      st_is "${R}/nest" enabled
    expect "the report names the entry the tree is still under"       out_has_text "the entry for ${R}/nest still authorizes a launch there"
    mkdir -p "${R}/nest/private/app/keep"; : > "${R}/nest/private/app/keep/held"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/nest"
    printf '%s' "${R}/nest/private/app" > "${rm_stub}/target"
    seed "@ ${R}/nest" "! ${R}/nest/private" "@ ${R}/nest/private/app"; seed_gc "${R}/nest" "${R}/nest/private/app"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/nest/private/app"
    expect "a removal under an excluded line whose deletion fails exits non-zero" rc_not0
    expect "its entry was dropped"                                    st_is "${R}/nest/private/app" absent
    expect "the report says its own entry no longer authorizes a launch" out_has_text "no longer authorizes a launch there"
    expect "and names no entry that still does, the excluded line refusing it" out_lacks_text "still authorizes"
    mkdir -p "${R}/top/mid/app/keep"; : > "${R}/top/mid/app/keep/held"
    chown -R "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/top"
    printf '%s' "${R}/top/mid/app" > "${rm_stub}/target"
    seed "% ${R}/top" "@ ${R}/top/mid" "@ ${R}/top/mid/app"; seed_gc "${R}/top/mid" "${R}/top/mid/app"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/top/mid/app"
    expect "a removal under a disabled project whose deletion fails exits non-zero" rc_not0
    expect "its entry was dropped"                                    st_is "${R}/top/mid/app" absent
    expect "the report says its own entry no longer authorizes a launch" out_has_text "no longer authorizes a launch there"
    expect "and names no entry that still does, the disabled line refusing it" out_lacks_text "still authorizes"
    RUN_EXTRA_ENV=()
    printf '%s\n' "${label_al_saved}" > "${AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${AL}"; cli_stub_reset
    # A hand-back that did not run disables the target's entry through the helper; a disable the helper refuses then
    # ends the unclaim non-zero with the entry still enabled, after the hand-back was attempted. The control fails
    # the hand-back alone: the entry is disabled, and the unclaim still ends non-zero, its reversal incomplete.
    mkdir -p "${R}/for4"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/for4"
    printf '%s\n' "@ ${R}/for4" >> "${FOR_AL}"
    cli_stub_reset; cli_stub_fail ai-tools-unclaim ai-tools-allowlist:--disable
    drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for4"
    expect "unclaim --for exits non-zero when the disable is refused" rc_not0
    expect "the target's entry is still enabled"                      st_for_is "${R}/for4" enabled
    expect "the hand-back was attempted ahead of the disable"         before ai-tools-unclaim "^${R}/for4${T}" ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--disable${T}${R}/for4$"
    cli_stub_reset; cli_stub_fail ai-tools-unclaim
    drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/for4"
    expect "control: the same unclaim disables the target's entry"    st_for_is "${R}/for4" disabled
    expect "control: and exits non-zero, the hand-back not run"       rc_not0

    # A line of the registry the writer cannot write back -- a path carrying both quote characters, which the grammar
    # reads and the formatter does not render -- stops every edit of the file, whatever path the edit names. remove
    # and unclaim refuse before their first change, disable reports the line once its edit fails, and each names it
    # under one code with the registry byte-identical. Each fixture validates first, so the refusal is the edit's.
    local al_saved for_saved ur_sha
    al_saved="$(cat "${AL}")"; for_saved="$(cat "${FOR_AL}")"
    mkdir -p "${R}/ur1" "${R}/ur2" "${R}/fur1"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/ur1" "${R}/ur2" "${R}/fur1"
    seed "@ ${R}/ur1" "@ ${R}/ur2" "@ ${R}/q\"q'q"
    expect "the registry holding the unrenderable line validates"     ai_tools_conf__validate_registry "${AL}" current
    ur_sha="$(sha "${AL}")"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/ur1"
    expect "remove over an unrenderable line exits non-zero"          rc_not0
    expect "that refusal names the line under its code"               out_has_text MSG-A5Y2
    expect "the tree stands"                                          test -d "${R}/ur1"
    expect "the registry is byte-identical"                           test "$(sha "${AL}")" = "${ur_sha}"
    expect "the refused remove reaches no helper"                     cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.disable "${R}/ur1"
    expect "disable over an unrenderable line exits non-zero"         rc_not0
    expect "that refusal names the line under its code"               out_has_text MSG-A5Y2
    expect "the entry is still enabled"                               st_is "${R}/ur1" enabled
    expect "the registry is byte-identical"                           test "$(sha "${AL}")" = "${ur_sha}"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f yes)" "${R}/ur2"
    expect "unclaim over an unrenderable line exits non-zero"         rc_not0
    expect "that refusal names the line under its code"               out_has_text MSG-A5Y2
    expect "the hand-back does not run"                               not_called ai-tools-unclaim
    expect "the label is not reverted"                                not_called ai-tools-relabel
    expect "the registry is byte-identical"                           test "$(sha "${AL}")" = "${ur_sha}"
    seed_for "@ ${R}/fur1" "@ ${R}/q\"q'q"
    ur_sha="$(sha "${FOR_AL}")"
    cli_stub_reset; drive cli ai-tools.projects.disable "$(f for)" "${FOR_USER}" "${R}/fur1"
    expect "disable --for over an unrenderable line exits non-zero"   rc_not0
    expect "the helper was asked to disable the entry"                cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--disable${T}${R}/fur1$"
    expect "the CLI names the target's line under its code"           out_has_text MSG-A5Y2
    expect "the target's registry is byte-identical"                  test "$(sha "${FOR_AL}")" = "${ur_sha}"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/fur1"
    expect "unclaim --for over an unrenderable line exits non-zero"   rc_not0
    expect "that refusal names the target's line under its code"      out_has_text MSG-A5Y2
    expect "the hand-back does not run"                               not_called ai-tools-unclaim
    expect "the helper is not asked to edit the target's registry"    cli_log_lacks ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--(remove|disable)"
    expect "the target's registry is byte-identical"                  test "$(sha "${FOR_AL}")" = "${ur_sha}"
    # The verb's own target is the line the writer cannot write back: the removal deletes that line before it renders
    # the rest, so an unclaim or a remove of it runs, and the disable a failed hand-back leaves, which keeps the line,
    # names it.
    local own_q="${R}/q\"q'q" own_r="${R}/r\"r'r"
    mkdir -p "${own_q}" "${own_r}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${own_q}" "${own_r}"
    seed "@ ${R}/ur1" "@ ${own_q}"
    drive cli ai-tools.projects.unclaim "$(f yes)" "${own_q}"
    expect "unclaim of the unrenderable line's own project exits 0"   rc_is 0
    expect "its hand-back runs"                                       cli_called ai-tools-unclaim
    expect "its entry is gone"                                        st_is "${own_q}" absent
    expect "the other entry stays, the file canonical"                test "$(cat "${AL}")" = "$(printf '%s\n' "${REG_MARKER}" "@ ${R}/ur1")"
    seed "@ ${R}/ur1" "@ ${own_q}"
    cli_stub_fail ai-tools-unclaim; drive cli ai-tools.projects.unclaim "$(f yes)" "${own_q}"
    expect "a failed hand-back of that project exits non-zero"        rc_not0
    expect "the disable it leaves names the line under its code"      out_has_text MSG-A5Y2
    expect "the entry is still enabled"                               st_is "${own_q}" enabled
    seed "@ ${R}/ur1" "@ ${own_q}" "@ ${own_r}"
    drive cli ai-tools.projects.unclaim "$(f yes)" "${own_q}"
    expect "another unrenderable line still refuses the unclaim"      rc_not0
    expect "that refusal names the other line"                        out_has_text "@ ${own_r}"
    expect "and the hand-back does not run"                           not_called ai-tools-unclaim
    seed "@ ${R}/ur1" "@ ${own_q}"
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${own_q}"
    expect "remove of the unrenderable line's own project deletes it" test ! -e "${own_q}"
    expect "and drops its entry"                                      st_is "${own_q}" absent
    mkdir -p "${R}/fq\"q'q"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/fq\"q'q"
    seed_for "@ ${R}/fur1" "@ ${R}/fq\"q'q"
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f yes)" "${R}/fq\"q'q"
    expect "unclaim --for of the unrenderable line's own project runs the hand-back" cli_called ai-tools-unclaim
    expect "and asks the helper to remove the entry"                  cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--remove${T}${R}/fq\"q'q$"
    # A comment's control byte reaches the report as `?`: the grammar accepts one there, and the line may be another
    # operator's.
    seed "@ ${R}/ur1" "@ ${own_r} # note "$'\e'"[2J"
    expect "the registry whose comment carries an escape validates"   ai_tools_conf__validate_registry "${AL}" current
    drive cli ai-tools.projects.remove.inplace "$(f yes)" "${R}/ur1"
    expect "remove over a line whose comment carries an escape is refused" rc_not0
    expect "that refusal is the unrenderable line's"                  out_has_text MSG-A5Y2
    expect "the report shows the comment's escape as ?"               out_has_text "# note ?[2J"
    expect "and prints no escape byte"                                out_lacks_text $'\e'
    rm -rf "${own_r}" "${R}/fq\"q'q"
    printf '%s\n' "${al_saved}" > "${AL}"; printf '%s\n' "${for_saved}" > "${FOR_AL}"
    chown "${PROJECTS_USER}:${PROJECTS_USER}" "${AL}" "${FOR_AL}"

    for key in ai-tools.projects.clone ai-tools.projects.push ai-tools.status ai-tools.stop; do
        cli_stub_reset; drive cli "${key}" "$(f for)" "${FOR_USER}" "${SRC}"
        expect "--for is refused on ${key}"                           rc_not0
        expect "the refused ${key} --for reaches no helper"           cli_log_empty
    done
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "not-an-operator" "$(f yes)" "${R}/for1"
    expect "--for refuses an unenrolled target"                       rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    # A target in OPERATORS and outside ai-ops, the state a name written into operator.conf by hand leaves: the create
    # is refused before the snapshot, so it reaches no helper and makes no directory. The control puts the target back
    # in the group and drives the same create into its own refusal of a missing parent, which also precedes
    # the snapshot.
    cli_stub_ai_ops
    cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for-new"
    expect "create --for refuses a target outside ai-ops with exit 1" rc_is 1
    expect "that refusal carries its code"                            out_has_text MSG-B9Y4
    expect "that refusal reaches no helper"                           cli_log_empty
    expect "that refusal creates no directory"                        test ! -e "${R}/for-new"
    cli_stub_ai_ops "${FOR_USER}"
    # The snapshot's own refusal, the run's first sudo: the helper fails, and the run stops there having called it once
    # and made no directory.
    cli_stub_reset; cli_stub_fail ai-tools-allowlist
    drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for-new"
    expect "create --for stops at a snapshot the helper refuses, exit 1" rc_is 1
    expect "that refusal carries its code"                            out_has_text MSG-E8W4
    expect "that run called the helper once"                          test "$(cli_call_count ai-tools-allowlist)" = 1
    expect "that one call is the snapshot"                            cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--print$"
    expect "that refusal creates no directory"                        test ! -e "${R}/for-new"
    cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for-none/new"
    expect "control: a target in ai-ops passes the gate to the create's own refusal" out_has_text MSG-J3R8
    expect "control: and that refusal precedes the snapshot"          cli_log_empty
    # The same refusal over the target's snapshot: the run's one helper call is the snapshot, and no directory is made.
    local for_create_saved; for_create_saved="$(cat "${FOR_AL}")"
    seed_for "@ ${R}/fcq\"q'q"
    cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for-new"
    expect "create --for over an unrenderable line exits non-zero"    rc_not0
    expect "that refusal names the target's line under its code"      out_has_text MSG-A5Y2
    expect "that run called the helper once, for the snapshot"        test "$(cli_call_count ai-tools-allowlist)" = 1
    expect "that refusal creates no directory"                        test ! -e "${R}/for-new"
    printf '%s\n' "${for_create_saved}" > "${FOR_AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${FOR_AL}"
    # A `--for` create whose claim stops after the mkdir names the claim with `--for`: the shim makes the directory
    # as the projects user, so the claim's owner rule refuses it once it exists.
    cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for-made"
    expect "a create --for whose claim stops after the mkdir exits 1" rc_is 1
    expect "the run names the tree it left under its code"            out_has_text MSG-S3U5
    expect "and the claim with --for that finishes it" out_has_text "atr projects claim --for ${FOR_USER} ${R}/for-made"
    rm -rf "${R}/for-made"
    for who in root "${SANDBOX_USER}"; do
        cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${who}" "$(f yes)" "${R}/for1"
        expect "--for refuses ${who}"                                 rc_not0
        expect "that refusal reaches no helper"                       cli_log_empty
    done
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f for)" "${FOR_USER}" "$(f force)" "${R}/unreg"
    expect "--for with --force is refused"                            rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty

    # A command line the verb refuses is refused before the target's registry is read, the run's first sudo, in either
    # order of the flag: each verb FOR_ALLOWED_VERBS names with an unknown option exits 2 with an empty call log,
    # and so do a claim and a remove without a path. A create over a path that exists is refused the same way.
    local for_key
    for for_key in ai-tools.projects.claim ai-tools.projects.create ai-tools.projects.unclaim \
            ai-tools.projects.remove.inplace ai-tools.projects.enable ai-tools.projects.disable \
            ai-tools.projects.lockdown ai-tools.projects.handback ai-tools.projects.list \
            ai-tools.projects.secrets.lock ai-tools.projects.secrets.unlock; do
        cli_stub_reset; drive cli "${for_key}" "$(f for)" "${FOR_USER}" --bogus "${R}/for1"
        expect "${for_key} --for refuses an unknown option with exit 2, before the snapshot" quiet_rc 2
        cli_stub_reset; drive cli_for_first "${for_key}" --bogus "${R}/for1"
        expect "${for_key} with --for ahead of it refuses the same, before the snapshot" quiet_rc 2
    done
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" "${FOR_USER}"
    expect "claim --for without a path exits 2 before the snapshot"   quiet_rc 2
    cli_stub_reset; drive cli ai-tools.projects.remove.inplace "$(f for)" "${FOR_USER}" "$(f yes)"
    expect "remove --for without a path exits 2 before the snapshot"  quiet_rc 2
    cli_stub_reset; drive cli ai-tools.projects.create "$(f for)" "${FOR_USER}" "${R}/for1"
    expect "create --for over an existing path is refused before the snapshot" quiet_rc 1
    expect "under its code, naming the claim with --for"              out_has_text MSG-T4B9
    expect "and the claim it names carries --for" out_has_text "atr projects claim --for ${FOR_USER} ${R}/for1"
    # A command path no dispatch arm holds is refused as an unknown command under `--for`, exit 2 with no helper, ahead
    # of the `--for` refusal: a word, an unknown verb of a collection, and `admin`, which atr reads as its own first
    # word. A dispatched command outside FOR_ALLOWED_VERBS is the control, refused under the `--for` refusal at exit 1.
    cli_stub_reset; drive run_in "${R}" "$(f for)" "${FOR_USER}" bogus
    expect "--for before an unknown command exits 2 with no helper"   quiet_rc 2
    assert_msg MSG-S2H5 "${out}" "--for before an unknown command is the unknown-command refusal"
    cli_stub_reset; drive run_in "${R}" "$(f for)" "${FOR_USER}" projects bogus
    expect "--for before an unknown projects verb exits 2 with no helper" quiet_rc 2
    assert_msg MSG-S2H5 "${out}" "--for before an unknown projects verb is the unknown-command refusal"
    cli_stub_reset; drive run_in "${R}" "$(f for)" "${FOR_USER}" admin status
    expect "--for before admin exits 2 with no helper"                quiet_rc 2
    assert_msg MSG-S2H5 "${out}" "--for before admin is the unknown-command refusal"
    cli_stub_reset; drive cli_for_first ai-tools.status
    expect "control: --for before a command it does not apply to exits 1 with no helper" quiet_rc 1
    assert_msg MSG-U7R7 "${out}" "control: --for before ai-tools.status is the --for refusal"

    # ── H. Clone ──────────────────────────────────────────────────────────────────────
    # The clone rows run only against an installed CLI that honours the clone-area override; an older deployment would
    # put every clone in the real clone area, which the hermeticity contract forbids.
    HAVE_SBROOT=false; grep -q 'AI_TOOLS_SANDBOX_ROOT' "${CLI}" && HAVE_SBROOT=true
    if ! ${HAVE_SBROOT}; then
        section "ai-tools.projects.clone / .push / .remove.clone"
        skip "clone, push and clone-removal rows" "the installed ${CLI} predates the AI_TOOLS_SANDBOX_ROOT override; deploy the checkout first"
    else
    section "ai-tools.projects.clone"
    # The fixture clone area lies outside the static rule that labels the real one ai_tools_project_t, so a relabel
    # there leaves the clone root another type and the clone stops before it opens. The clone rows therefore run
    # with a getenforce that reports SELinux disabled, the state in which the clone does not take a label; the label
    # step is tests/unit/sandbox.sh's. The fixture area is the operator's, in the operator's group, and the root steps
    # are recorders, so the setgid bits normalize_clone sets hold only for a member of the clone's group. The opening
    # stops on a path outside the sandbox group, so a getent beside the getenforce answers the sandbox group
    # with the gid the file `clone-sandbox-gid` names: the operator's group for every row but the group stop's. Every
    # other lookup is the real getent. The stop on a group as the host holds it, root-owned and setgid, is
    # tests/unit/sandbox.sh's.
    local selinux_off="${R}/selinux-off-bin" clone_gid_file="${R}/selinux-off-bin/clone-sandbox-gid" operator_gid
    operator_gid="$(id -g "${PROJECTS_USER}")"
    mkdir -p "${selinux_off}"
    printf '#!/bin/sh\necho Disabled\n' > "${selinux_off}/getenforce"
    printf '#!/bin/sh\nif [ "$#" -eq 2 ] && [ "$1" = group ] && [ "$2" = %q ]; then\n    printf "%%s:x:%%s:\\n" "$2" "$(cat %q)"\n    exit 0\nfi\nexec %q "$@"\n' \
        "${SANDBOX_GROUP}" "${clone_gid_file}" "$(type -P getent)" > "${selinux_off}/getent"
    printf '%s\n' "${operator_gid}" > "${clone_gid_file}"
    chmod 0755 "${selinux_off}" "${selinux_off}/getenforce" "${selinux_off}/getent"; chmod 0644 "${clone_gid_file}"
    RUN_EXTRA_ENV=(PATH="${selinux_off}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    expect "control: the getent beside the clone rows answers the sandbox group with the operator's group" \
        test "$(runuser -u "${PROJECTS_USER}" -- "${selinux_off}/getent" group "${SANDBOX_GROUP}" | cut -d: -f3)" = "${operator_gid}"
    seed
    cli_stub_reset; drive cli ai-tools.projects.clone "${SRC}"
    expect "clone exits 0"                                            rc_is 0
    expect "a clone without another account's entry opens without the opening's stop" out_lacks_text MSG-B3Q8
    expect "a clone in the group the opening expects opens without the group's stop" out_lacks_text MSG-W5B2
    expect "clone lands under the sandbox area, named after the source" test -d "${SBROOT}/${N_SRC}/.git"
    expect "clone pushes the default branch, sandbox/<base>"          test -n "$(remote_tip sandbox/main)"
    expect "clone registers the clone"                                st_is "${SBROOT}/${N_SRC}" enabled
    expect "clone scans the clone for secrets before opening it"      cli_called ai-tools-lockdown "^--gate${T}--${T}"
    expect "the scan is given the clone's path"                       cli_called ai-tools-lockdown "${T}--${T}${SBROOT}/${N_SRC}$"
    expect "clone registers safe.directory for the clone"             cli_called ai-tools-safedir "^${SBROOT}/${N_SRC}$"
    # The operator is outside the sandbox group, so its group and setgid bit come from root (tests/unit/sandbox.sh
    # measures the tree an operator outside the group leaves).
    expect "clone sets the group and setgid through ai-tools-setgid"  cli_called ai-tools-setgid "^${SBROOT}/${N_SRC}$"
    expect "clone applies the ACL, .git included, through ai-tools-setfacl" \
        cli_called ai-tools-setfacl "^--with-git${T}${SBROOT}/${N_SRC}$"
    expect "the root steps follow the secret scan" \
        before ai-tools-lockdown "^--gate${T}" ai-tools-setgid "^${SBROOT}/${N_SRC}$"
    expect "the ACL step follows the setgid step" \
        before ai-tools-setgid "^${SBROOT}/${N_SRC}$" ai-tools-setfacl "^--with-git${T}"
    expect "the clone is shallow"                                     test "$(gitr -C "${SBROOT}/${N_SRC}" rev-list --count HEAD)" -eq 1

    cli_stub_reset; drive cli ai-tools.projects.clone "$(f branch)" "feature/x" "$(f dir)" "${N_C2}" "${SRC}"
    expect "clone --branch names the pushed branch"                   test -n "$(remote_tip feature/x)"
    expect "clone --dir names the clone directory"                    test -d "${SBROOT}/${N_C2}/.git"
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f from)" "base2" "$(f branch)" "sb3" "$(f dir)" "${N_C3}" "${SRC}"
    expect "clone --from forks the branch from that base"             test "$(remote_tip sb3)" = "$(gitr -C "${SRC}" rev-parse base2)"
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f yes)" "$(f dir)" "${N_C4}" "${SRC}"
    expect "clone accepts --yes"                                      test "${rc}" -eq 0 -a -d "${SBROOT}/${N_C4}/.git"
    # The registration follows the push and the clone, so a registry line the writer cannot write back refuses the clone
    # before either.
    local clone_al_saved; clone_al_saved="$(cat "${AL}")"
    printf '%s\n' "@ ${R}/cq\"q'q" >> "${AL}"
    expect "the registry holding the unrenderable line validates"     ai_tools_conf__validate_registry "${AL}" current
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f yes)" "$(f branch)" "sb-unrenderable" "$(f dir)" "unrenderable" "${SRC}"
    expect "clone over an unrenderable line exits non-zero"           rc_not0
    expect "that refusal names the line under its code"               out_has_text MSG-A5Y2
    expect "the refused clone pushes no branch"                       test -z "$(remote_tip sb-unrenderable)"
    expect "the refused clone makes no clone directory"               test ! -e "${SBROOT}/unrenderable"
    printf '%s\n' "${clone_al_saved}" > "${AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${AL}"

    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${N_C4}"
    expect "clone on an existing clone path resumes its finalization" cli_called ai-tools-lockdown "^--gate${T}--${T}"
    expect "the resume is given that clone's path"                    cli_called ai-tools-lockdown "${T}--${T}${SBROOT}/${N_C4}$"
    expect "the resume makes no second clone"                         test "$(find "${SBROOT}" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 4
    expect "the resumed clone stays registered"                       st_is "${SBROOT}/${N_C4}" enabled
    expect "a resume over an opened clone runs neither root step"     not_called ai-tools-setgid
    expect "nor the ACL step"                                         not_called ai-tools-setfacl
    # A resume on a clone already opened leaves the tree as it is: a directory the operator sealed inside it since keeps
    # its mode, where a normalize re-run over the tree would open it to the group.
    sealed="${SBROOT}/${N_C4}/private"
    mkdir -m 700 "${sealed}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${sealed}"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${N_C4}"
    expect "a resume on an opened clone keeps a directory sealed inside it at 700" test "$(perm "${sealed}")" = 700

    # The clone opening stops ahead of its first write where the area's default ACL names another account, where a path
    # of the private clone holds another account's entry that the opening's masks would widen or sits in a group other
    # than the sandbox group, or where the reading cannot be made. A stopped clone stays private, unregistered
    # and untouched by a root step; a fresh stop does not write the guard, and a resumed one keeps the guard a failed
    # gate wrote. A resume stops again while the cause stands and opens once it is gone. The section's first clone,
    # without such a path, opens without the stop.
    clone_private_unopened() {  # clone_private_unopened <clone>: owner-only root, unregistered, no root step reached
        [[ "$(perm "$1")" == 700 && "$(st "$1")" == absent ]] && ! cli_called ai-tools-setgid && ! cli_called ai-tools-setfacl
    }
    # An area whose default ACL names a third account: the merge would write that entry on every path, so the opening
    # stops naming the area. The root inherits the entry masked by its 0700 create mode.
    local open_root="${N_OPEN_ROOT}" open_entry="${N_OPEN_ENTRY}" open_area="${N_OPEN_AREA}" open_group="${N_OPEN_GROUP}"
    setfacl -m "d:u:65533:r-x" "${SBROOT}"
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f dir)" "${open_root}" "${SRC}"
    expect "a clone under an area default naming another account: the root holds the entry masked" \
        bash -c 'grep -qE "^user:65533:r-x[[:space:]]+#effective:---" <<<"$(getfacl -p -n -- "$1" 2>/dev/null)"' _ "${SBROOT}/${open_root}"
    assert_msg MSG-F9B2 "${out}" "an area default naming another account stops the opening ahead of its first write"
    expect "that stop exits 1"                                        rc_is 1
    expect "that stop names the area"                                 out_line_has_text "${SBROOT}" "Clone area:"
    expect "that stop names the area's entry"                         out_line_has_text "default:user:65533:r-x" "ACL entry:"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_root}"
    expect "a fresh stop does not write the guard"                    test ! -e "${SBROOT}/${open_root}/CLAUDE.md"
    # Without the area's default, the root still holds the entry it inherited, which the opening's mask would bring
    # into effect.
    setfacl -k "${SBROOT}"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_root}"
    assert_msg MSG-B3Q8 "${out}" "a resume over a root holding a masked entry stops ahead of its first write"
    expect "that stop exits 1"                                        rc_is 1
    expect "that stop names the root"                                 out_line_has_text "${SBROOT}/${open_root}" "Path:"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_root}"
    # The entry goes without a mask recalculation, which would raise the mask to the group entry's r-x and leave
    # the root opened rather than private.
    setfacl -n -x "u:65533" "${SBROOT}/${open_root}"
    expect "control: without the entry the root is still owner-only"  test "$(perm "${SBROOT}/${open_root}")" = 700
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_root}"
    expect "once the entry is gone, the resume opens the clone"       rc_is 0
    expect "and registers it"                                         st_is "${SBROOT}/${open_root}" enabled
    # An entry a path inside the clone holds: a clone the failed gate left private, then a file given another account's
    # masked entry, then a resume.
    cli_stub_reset; cli_stub_fail ai-tools-lockdown
    drive cli ai-tools.projects.clone "$(f dir)" "${open_entry}" "${SRC}"
    expect "control: the failed gate leaves the clone private with its guard" \
        bash -c '[[ "$(stat -c %a "$1")" == 700 ]] && grep -q ai-tools-lockdown-guard "$1/CLAUDE.md"' _ "${SBROOT}/${open_entry}"
    setfacl -n -m "u:65533:rw-,m::---" "${SBROOT}/${open_entry}/README.md"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_entry}"
    assert_msg MSG-B3Q8 "${out}" "a resume over a file holding a masked entry stops"
    expect "that stop names the file"                                 out_line_has_text "${SBROOT}/${open_entry}/README.md" "Path:"
    expect "that stop names the entry"                                out_line_has_text "user:65533:rw-" "ACL entry:"
    expect "that stop names the bits the access mask would grant"     out_has_text "would grant read and write"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_entry}"
    expect "the guard stays in the clone"                             grep -q ai-tools-lockdown-guard "${SBROOT}/${open_entry}/CLAUDE.md"
    expect "the file keeps its mode"                                  test "$(perm "${SBROOT}/${open_entry}/README.md")" = 600
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_entry}"
    assert_msg MSG-B3Q8 "${out}" "a second resume stops again while the entry stands"
    setfacl -n -x "u:65533" "${SBROOT}/${open_entry}/README.md"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_entry}"
    expect "once the entry is gone, the resume opens the clone"       rc_is 0
    expect "and clears the guard"                                     test ! -e "${SBROOT}/${open_entry}/CLAUDE.md"
    # An area whose default ACL does not read: a getfacl that fails on the default ACL alone stands ahead of the real
    # one for this row.
    local getfacl_fails="${R}/getfacl-fails-bin"
    mkdir -p "${getfacl_fails}"
    printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = -d ] && exit 1; done\nexec /usr/bin/getfacl "$@"\n' > "${getfacl_fails}/getfacl"
    chmod 0755 "${getfacl_fails}" "${getfacl_fails}/getfacl"
    RUN_EXTRA_ENV=(PATH="${getfacl_fails}:${selinux_off}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f dir)" "${open_area}" "${SRC}"
    assert_msg MSG-S6N9 "${out}" "an area whose default ACL does not read stops the opening"
    expect "that stop names the area"                                 out_line_has_text "${SBROOT}" "Clone area:"
    expect "that stop names the area's default ACL"                   out_has_text "default ACL could not be verified"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_area}"
    RUN_EXTRA_ENV=(PATH="${selinux_off}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_area}"
    expect "control: with the default ACL read, the resume opens the clone" rc_is 0
    # A clone whose paths sit in a group other than the sandbox group: the getent answers the sandbox group with a gid
    # no path holds, so the opening stops at the clone root whatever its bits. Fresh, then resumed over the guard
    # a failed gate wrote, then with the operator's group as the control.
    printf '65533\n' > "${clone_gid_file}"
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f dir)" "${open_group}" "${SRC}"
    assert_msg MSG-W5B2 "${out}" "a fresh clone in another group stops the opening ahead of its first write"
    expect "that stop exits 1"                                        rc_is 1
    expect "that stop names the clone root"                           out_line_has_text "${SBROOT}/${open_group}" "Path:"
    expect "and the group the opening expects"                        out_line_has_text "${SANDBOX_GROUP}" "Expected group:"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_group}"
    expect "a fresh stop does not write the guard"                    test ! -e "${SBROOT}/${open_group}/CLAUDE.md"
    cli_stub_reset; cli_stub_fail ai-tools-lockdown
    drive cli ai-tools.projects.clone "${SBROOT}/${open_group}"
    expect "control: the failed gate leaves the clone private with its guard" \
        bash -c '[[ "$(stat -c %a "$1")" == 700 ]] && grep -q ai-tools-lockdown-guard "$1/CLAUDE.md"' _ "${SBROOT}/${open_group}"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_group}"
    assert_msg MSG-W5B2 "${out}" "a resume over a clone in another group stops"
    expect "the clone stays private, unregistered, no root step reached" clone_private_unopened "${SBROOT}/${open_group}"
    expect "a resumed stop keeps the guard it found"                  grep -q ai-tools-lockdown-guard "${SBROOT}/${open_group}/CLAUDE.md"
    printf '%s\n' "${operator_gid}" > "${clone_gid_file}"
    cli_stub_reset; drive cli ai-tools.projects.clone "${SBROOT}/${open_group}"
    expect "control: in the group the opening expects, the resume opens the clone" rc_is 0
    expect "and clears the guard"                                     test ! -e "${SBROOT}/${open_group}/CLAUDE.md"

    cli_stub_reset; drive cli ai-tools.projects.clone "${SRC}" "$(f from)"
    expect "clone --from without a value is refused"                  rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.clone "${R}/plain"
    expect "clone refuses a directory that is not a repository"       rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f dir)" "${N_C2}" "${SRC}"
    expect "clone refuses an existing destination"                    rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.clone "$(f from)" "no-such-ref" "$(f dir)" "${N_C5}" "${SRC}"
    expect "clone refuses an unknown base"                            rc_not0
    expect "the refused clone makes no directory"                     test ! -e "${SBROOT}/${N_C5}"
    RUN_EXTRA_ENV=()

    # ── I. Push, and the clone kind's removal ─────────────────────────────────────────
    section "ai-tools.projects.push / ai-tools.projects.remove.clone"
    runuser -u "${PROJECTS_USER}" -- git -C "${SBROOT}/${N_SRC}" -c user.name=cli-flags -c user.email=cli-flags@example.invalid \
        -c commit.gpgsign=false commit --allow-empty -m "sandbox work" >/dev/null 2>&1
    # The verb does not take any option: one is refused with the usage status ahead of the push, since the confirm
    # defaults to yes and a `--dry-run` dropped from the command line would push where the caller asked to look.
    # The unpushed commit stays unpushed, which the first successful push row then reads as its own precondition.
    cli_stub_reset; drive cli ai-tools.projects.push "$(f dry-run)" "${SBROOT}/${N_SRC}"
    expect "push refuses --dry-run with exit 2, no helper"           quiet_rc 2
    expect "the refused push advances no branch"                      test "$(remote_tip sandbox/main)" != "$(gitr -C "${SBROOT}/${N_SRC}" rev-parse HEAD)"
    drive cli ai-tools.projects.push "${SBROOT}/${N_SRC}" "${R}/pa"
    expect "push refuses two paths with exit 2, no helper"            quiet_rc 2
    cli_stub_reset; drive cli ai-tools.projects.push "${SBROOT}/${N_SRC}"
    expect "push exits 0"                                             rc_is 0
    expect "push advances the remote branch to the clone's HEAD"      test "$(remote_tip sandbox/main)" = "$(gitr -C "${SBROOT}/${N_SRC}" rev-parse HEAD)"
    expect "push reaches no helper"                                   cli_log_empty
    drive cli ai-tools.projects.push "${SBROOT}/${N_SRC}"
    expect "push with nothing to push exits 0"                        rc_is 0
    drive cli ai-tools.projects.push "${R}/pa"
    expect "push refuses a path that is not a clone"                  rc_not0
    drive cli_in "${SBROOT}/${N_SRC}" ai-tools.projects.push
    expect "push without a path acts on the clone the current directory is in" rc_is 0

    cli_stub_reset; drive cli ai-tools.projects.remove.clone "${SBROOT}/${N_C2}"
    expect "the clone removal declines with no terminal"              rc_not0
    expect "the declined removal leaves the clone"                    test -d "${SBROOT}/${N_C2}"
    expect "the declined removal leaves the entry"                    st_is "${SBROOT}/${N_C2}" enabled
    # The confirm answered yes and a name that is not the clone's typed at the challenge: the challenge is asked,
    # and its mismatch leaves the clone and its entry.
    cli_stub_reset; drive cli_tty 'y\nnot-the-clone\n' ai-tools.projects.remove.clone "${SBROOT}/${N_C2}"
    expect "the clone removal asks for the typed name after the confirm" out_has_text "the name did not match"
    expect "a mistyped name leaves the clone"                         test -d "${SBROOT}/${N_C2}"
    expect "a mistyped name leaves the entry"                         st_is "${SBROOT}/${N_C2}" enabled
    cli_stub_reset; drive cli_in "${SBROOT}/${N_C2}" ai-tools.projects.remove.clone "$(f yes)"
    expect "the clone removal --yes without a path is refused"        rc_is 2
    expect "the refused removal leaves the clone"                     test -d "${SBROOT}/${N_C2}"
    cli_stub_reset; drive cli ai-tools.projects.remove.clone "$(f yes)" "${SBROOT}/${N_C2}"
    expect "the clone removal --yes <path> deletes the clone"         test ! -e "${SBROOT}/${N_C2}"
    expect "the clone removal --yes drops the entry"                  st_is "${SBROOT}/${N_C2}" absent
    expect "the clone removal --yes drops safe.directory"             cli_called ai-tools-safedir "^--remove${T}${SBROOT}/${N_C2}$"
    expect "the clone removal --yes runs no hand-back"                not_called ai-tools-unclaim
    expect "a clone removal run from outside the clone does not name cd" out_lacks_text "cd somewhere else"
    cli_stub_reset; drive cli_in "${SBROOT}/${N_C3}" ai-tools.projects.remove.clone "$(f yes)" "${SBROOT}/${N_C3}"
    expect "a clone removal run from inside the clone deletes it"     test ! -e "${SBROOT}/${N_C3}"
    expect "and names cd"                                             out_has_text "cd somewhere else"
    cli_stub_reset; drive cli ai-tools.projects.remove.clone "$(f yes)" "${R}/pa"
    expect "the clone kind is decided by the path: a project in place takes the registry gate" rc_not0
    expect "that refusal leaves the tree"                             test -d "${R}/pa"
    # A clone the `--for` target holds, the shape a create for that account in the clone area leaves: read with one
    # `stat` as the target, accepted on its root's owner, deleted, and its entry dropped from the target's registry
    # through the helper. The shim runs the owner's commands as the projects user, so the fixture is opened to it.
    # The clone's safe.directory entry is added beside the ones the file holds, since the removal drops only an entry it
    # finds listed.
    local for_clone="${SBROOT}/for-clone" for_clone_saved
    for_clone_saved="$(cat "${FOR_AL}")"
    mkdir -p "${for_clone}/.git"; : > "${for_clone}/.git/HEAD"
    chown -R "${FOR_USER}:${FOR_GROUP}" "${for_clone}"; chmod -R a+rwX "${for_clone}"
    seed_for "@ ${for_clone}"
    git config --file "${GC}" --add safe.directory "${for_clone}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${GC}"
    expect "control: the clone's safe.directory entry is listed"     gc_has "${for_clone}"
    # A path nested under a clone is refused by the path check, ahead of the snapshot that is a `--for` run's first
    # sudo.
    cli_stub_reset; drive cli ai-tools.projects.remove.clone "$(f for)" "${FOR_USER}" "$(f yes)" "${for_clone}/.git"
    expect "remove --for of a path nested in the clone area is refused"   rc_not0
    expect "that refusal is the one-level path check"                 out_has_text MSG-W3H3
    expect "and comes ahead of the registry snapshot"                 not_called ai-tools-allowlist
    expect "and leaves the clone"                                     test -d "${for_clone}/.git"
    cli_stub_reset; drive cli ai-tools.projects.remove.clone "$(f for)" "${FOR_USER}" "$(f yes)" "${for_clone}"
    expect "remove --for of a clone the target holds exits 0"         rc_is 0
    expect "the clone is read with one stat as the target"            cli_called runas "^${FOR_USER}${T}stat${T}"
    expect "and is deleted"                                           test ! -e "${for_clone}"
    expect "its entry is dropped through the helper" \
        cli_called ai-tools-allowlist "^--operator${T}${FOR_USER}${T}--remove${T}${for_clone}$"
    expect "and its safe.directory entry is dropped"                  cli_called ai-tools-safedir "^--remove${T}${for_clone}$"
    rm -rf "${for_clone}"
    printf '%s\n' "${for_clone_saved}" > "${FOR_AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${FOR_AL}"
    # A clone removal whose deletion fails reports the entry the clone had and the one that still covers it, read
    # from the registry record ahead of the registry step. The `rm` stub of the `--for` group fails the clone's path;
    # an enabled entry over the clone area is the covering one, and a clone no line names had no entry of its own, since
    # a clone is removed on its place, its owner and its shape.
    local clone_al_saved; clone_al_saved="$(cat "${AL}")"
    printf '%s' "${SBROOT}/${N_SRC}" > "${rm_stub}/target"
    RUN_EXTRA_ENV=(PATH="${rm_stub}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    seed "@ ${SBROOT}" "@ ${SBROOT}/${N_SRC}"; seed_gc "${SBROOT}/${N_SRC}"
    drive cli ai-tools.projects.remove.clone "$(f yes)" "${SBROOT}/${N_SRC}"
    expect "a clone removal whose deletion fails exits non-zero"      rc_not0
    expect "the clone is left on disk"                                test -d "${SBROOT}/${N_SRC}"
    expect "its entry was dropped ahead of the deletion"              st_is "${SBROOT}/${N_SRC}" absent
    expect "the report says the clone's own entry is removed"         out_has_text "clone's own registry entry is removed"
    expect "and names the entry over the clone area that still covers it" out_has_text "the entry for ${SBROOT} still authorizes a launch there"
    seed "@ ${R}/pa"; seed_gc "${SBROOT}/${N_SRC}"
    drive cli ai-tools.projects.remove.clone "$(f yes)" "${SBROOT}/${N_SRC}"
    expect "a removal of a clone no line names, its deletion failing, exits non-zero" rc_not0
    expect "the report says the clone had no entry of its own"        out_has_text "clone had no registry entry of its own"
    expect "and does not say an entry of its own was removed"         out_lacks_text "own registry entry is removed"
    expect "and names no entry that covers it, there being none"      out_lacks_text "still authorizes"
    RUN_EXTRA_ENV=()
    printf '%s\n' "${clone_al_saved}" > "${AL}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${AL}"; cli_stub_reset
    rm -rf "${SBROOT:?}/${N_SRC}"
    fi

    # ── J. Lockdown and reclaim ───────────────────────────────────────────────────────
    section "ai-tools.projects.lockdown / ai-tools.projects.handback"
    seed "@ ${R}/pa"
    cli_stub_reset; drive cli ai-tools.projects.lockdown "${R}/pa"
    expect "lockdown gives the helper the project's path"             cli_called ai-tools-lockdown "^--${T}${R}/pa$"
    expect "lockdown passes no flag by default"                       test "$(cli_calls ai-tools-lockdown)" = "--${T}${R}/pa"
    cli_stub_reset; cli_stub_secrets "${R}/pa/.env"; cli_stub_decline_lockdown
    drive cli ai-tools.projects.lockdown "${R}/pa"
    expect "a declined lockdown exits 6, the decline code"            rc_is 6
    cli_stub_reset
    for k in dry-run yes yes.short; do
        cli_stub_reset; drive cli ai-tools.projects.lockdown "$(f "${k}")" "${R}/pa"
        expect "lockdown passes $(f "${k}") through to the helper"     cli_called ai-tools-lockdown "^$(f "${k}")${T}--${T}${R}/pa$"
    done
    cli_stub_reset; drive cli ai-tools.projects.lockdown -n "${R}/pa"
    expect "lockdown has no -n short form, no helper"                 quiet_refusal
    for pair in "dry-run yes" "yes dry-run" "dry-run yes.short"; do
        read -r k1 k2 <<< "${pair}"
        cli_stub_reset; drive cli ai-tools.projects.lockdown "$(f "${k1}")" "$(f "${k2}")" "${R}/pa"
        expect "lockdown refuses $(f "${k1}") $(f "${k2}") with exit 2, no helper" quiet_rc 2
    done
    cli_stub_reset; drive cli ai-tools.projects.unclaim "$(f force)" -n "${R}/unreg"
    expect "unclaim has no -n short form, no helper"                  quiet_refusal
    guard="${R}/pa/CLAUDE.md"
    printf '<!-- ai-tools-lockdown-guard -->\n# guard\n' > "${guard}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${guard}"
    cli_stub_reset; drive cli ai-tools.projects.lockdown "$(f dry-run)" "${R}/pa"
    expect "a dry-run lockdown leaves the guard file"                 test -f "${guard}"
    # A preview closes with a line of its own, and not with the one an apply closes with. The helper's two previews
    # print different last lines, a scan that found a path and an empty one, so each is given its own; the run reached
    # the helper and exited 0 before its close is read, since a refusal lacks the apply's line as well.
    local lockdown_preview_line
    for lockdown_preview_line in "ai-tools-lockdown: dry-run: no changes made" \
            "ai-tools-lockdown: no secret-matching paths, and no owner-only paths to seal, under ${R}/pa"; do
        cli_stub_reset; cli_stub_output ai-tools-lockdown "${lockdown_preview_line}"
        drive cli ai-tools.projects.lockdown "$(f dry-run)" "${R}/pa"
        expect "a preview exits 0"                                    rc_is 0
        expect "it prints the helper's line: ${lockdown_preview_line}"       out_has_text "${lockdown_preview_line}"
        expect "it closes saying that no path was changed"            out_has_text "dry run -- no path was changed"
        expect "it does not close with the line of an apply"          out_lacks_text "lockdown done"
    done
    cli_stub_reset; drive cli ai-tools.projects.lockdown "${R}/pa"
    expect "control: an apply closes with its own line"               out_has_text "lockdown done: ${R}/pa"
    expect "control: an apply does not read as a preview"             out_lacks_text "dry run"
    expect "a completed lockdown clears the guard file"               test ! -e "${guard}"
    cli_stub_reset; drive cli ai-tools.projects.lockdown "${R}/plain"
    expect "lockdown refuses a path outside every project"            rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.lockdown --bogus "${R}/pa"
    expect "lockdown refuses an unknown option with exit 2, no helper" quiet_rc 2

    cli_stub_reset; drive cli ai-tools.projects.handback "${R}/pa"
    expect "reclaim hands the project to the reclaim helper"          cli_called ai-tools-reclaim "^${R}/pa$"
    cli_stub_reset; drive cli ai-tools.projects.handback "$(f full)" "${R}/pa"
    expect "reclaim --full asks the helper for the skipped trees"     cli_called ai-tools-reclaim "^$(f full)${T}${R}/pa$"
    cli_stub_reset; drive cli_in "${R}/pa" ai-tools.projects.handback
    expect "reclaim without a path acts on the project the current directory is in" cli_called ai-tools-reclaim "^${R}/pa$"
    cli_stub_reset; drive cli ai-tools.projects.handback "${R}/plain"
    expect "reclaim refuses a path outside every project"             rc_not0
    expect "that refusal reaches no helper"                           cli_log_empty
    cli_stub_reset; drive cli ai-tools.projects.handback --bogus "${R}/pa"
    expect "reclaim refuses an unknown option with exit 2, no helper"  quiet_rc 2
    # A helper that ends non-zero, a child whose handback failed among the causes, closes the run at 1 on a line
    # and a journald record that say the handback did not complete. A logger ahead of the real one on the run's PATH
    # keeps the record it is handed, which log.lib.sh writes through `logger --journald`.
    local hb_bin="${R}/logger-bin" hb_records="${R}/logger.records"
    mkdir -p "${hb_bin}"; : > "${hb_records}"; chown "${PROJECTS_USER}" "${hb_records}"
    printf '#!/bin/sh\nif [ "$1" = --journald ]; then cat >> "%s"; else printf "%%s\\n" "$*" >> "%s"; fi\n' \
        "${hb_records}" "${hb_records}" > "${hb_bin}/logger"
    chmod 0755 "${hb_bin}" "${hb_bin}/logger"
    RUN_EXTRA_ENV=(PATH="${hb_bin}:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
    cli_stub_reset; cli_stub_fail ai-tools-reclaim; drive cli ai-tools.projects.handback "${R}/pa"
    expect "a handback whose helper ends at 1 exits 1"                rc_is 1
    expect "it says the handback did not complete"                    out_has_text "Handback did not complete."
    hb_failed_record() { grep -q "^MESSAGE=handback of ${R}/pa did not complete" "${hb_records}" \
        && grep -qx "AI_TOOLS_RESULT=failed" "${hb_records}"; }
    expect "and its journald record says failed"                      hb_failed_record
    : > "${hb_records}"
    cli_stub_reset; drive cli ai-tools.projects.handback "${R}/pa"
    hb_ok_record() { grep -qx "AI_TOOLS_RESULT=ok" "${hb_records}" && ! grep -qx "AI_TOOLS_RESULT=failed" "${hb_records}"; }
    expect "control: a handback whose helper exits 0 records ok"      hb_ok_record
    RUN_EXTRA_ENV=()

    # ── J2. Lock and unlock named paths ───────────────────────────────────────────────
    # The CLI checks each path as the invoker and hands ai-tools-secrets the real paths of one project after `--`, its
    # options ahead of them; every refusal of the command line or of a path comes before the helper's sudo.
    section "ai-tools.projects.secrets.lock / ai-tools.projects.secrets.unlock"
    mkdir -p "${R}/pa/sub" "${R}/pb"
    : > "${R}/pa/notes.txt"; : > "${R}/pb/file"
    ln -sfn sub "${R}/pa/link"
    chown -h "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pa/sub" "${R}/pb" "${R}/pa/notes.txt" "${R}/pb/file" "${R}/pa/link"
    seed "@ ${R}/pa" "@ ${R}/pb"
    cli_stub_reset; drive cli ai-tools.projects.secrets.lock "${R}/pa/notes.txt"
    expect "lock gives the helper its direction and the path after --" cli_called ai-tools-secrets "^lock${T}--${T}${R}/pa/notes.txt$"
    for k in yes yes.short; do
        cli_stub_reset
        drive cli ai-tools.projects.secrets.lock "$(f "${k}")" "${R}/pa/notes.txt" "${R}/pa/sub" "${R}/pa/notes.txt"
        expect "lock passes $(f "${k}") as --yes and each path once, in the order named" \
            cli_called ai-tools-secrets "^lock${T}--yes${T}--${T}${R}/pa/notes.txt${T}${R}/pa/sub$"
    done
    cli_stub_reset; drive cli_in "${R}/pa" ai-tools.projects.secrets.unlock notes.txt
    expect "unlock resolves a relative path and gives the helper the real one" \
        cli_called ai-tools-secrets "^unlock${T}--${T}${R}/pa/notes.txt$"
    cli_stub_reset; drive cli ai-tools.projects.secrets.unlock "$(f yes)" "${R}/pa/notes.txt"
    expect "unlock refuses --yes with exit 2, no helper"              quiet_rc 2
    expect "under its code"                                           out_has_line MSG-H7J5
    for key in ai-tools.projects.secrets.lock ai-tools.projects.secrets.unlock; do
        cli_stub_reset; drive cli "${key}" --bogus "${R}/pa/notes.txt"
        expect "${key} refuses an unknown option with exit 2, no helper" quiet_rc 2
        cli_stub_reset; drive cli "${key}"
        expect "${key} without a path exits 2, no helper"             quiet_rc 2
        cli_stub_reset; drive cli "${key}" "${R}/pa"
        expect "${key} refuses the project's own directory, no helper" quiet_rc 1
        cli_stub_reset; drive cli "${key}" "${R}/pa/notes.txt" "${R}/pb/file"
        expect "${key} refuses paths of two projects in one run, no helper" quiet_rc 1
        cli_stub_reset; drive cli "${key}" "${R}/plain"
        expect "${key} refuses a path outside every project, no helper" quiet_rc 1
        cli_stub_reset; drive cli "${key}" "${R}/pa/link"
        expect "${key} refuses a path typed through a link under the project, no helper" quiet_rc 1
        expect "and names the command over the real path" out_has_text "atr projects secrets ${key##*.} ${R}/pa/sub"
    done
    cli_stub_reset; drive cli ai-tools.projects.secrets
    expect "a bare projects secrets names its verbs with exit 2, no helper" quiet_rc 2
    expect "under its code"                                           out_has_line MSG-Y3X7
    cli_stub_reset; drive cli ai-tools.projects.secrets bogus "${R}/pa/notes.txt"
    expect "an unknown verb of projects secrets is an unknown command, exit 2, no helper" quiet_rc 2
    expect "naming the help of projects secrets"                      out_has_text "atr projects secrets help"
    cli_stub_reset; cli_stub_fail_status ai-tools-secrets 6
    drive cli ai-tools.projects.secrets.lock "${R}/pa/notes.txt"
    expect "the helper's decline is the command's exit 6"             rc_is 6
    cli_stub_reset; cli_stub_fail ai-tools-secrets
    drive cli ai-tools.projects.secrets.unlock "${R}/pa/notes.txt"
    expect "a helper that fails fails the command"                    rc_is 1
    cli_stub_reset; cli_stub_fail_status ai-tools-secrets 3
    drive cli ai-tools.projects.secrets.unlock "${R}/pa/notes.txt"
    expect "the helper's refusal of a protected path or an operator's configuration is the command's exit 3" rc_is 3
    # A link outside the project is followed as the kernel follows it: a `..` after it, and a relative path
    # from a working directory entered through it, read the link inside the project. The outside link alone is
    # the control.
    ln -sfn pa/sub "${R}/alias"
    chown -h "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/alias"
    for key in ai-tools.projects.secrets.lock ai-tools.projects.secrets.unlock; do
        cli_stub_reset; drive cli "${key}" "${R}/alias/../link"
        expect "${key} refuses a path whose '..' after an outside link meets the link under the project, no helper" quiet_rc 1
        cli_stub_reset; drive cli_in "${R}/alias" "${key}" ../link
        expect "${key} refuses the same path typed relative to a working directory entered through the outside link" quiet_rc 1
    done
    cli_stub_reset; drive cli ai-tools.projects.secrets.lock "${R}/alias"
    expect "control: a path typed through a link outside the project reaches the helper as its real path" \
        cli_called ai-tools-secrets "^lock${T}--${T}${R}/pa/sub$"
    # Every argument after `--` is a path, the spellings the two argument passes rewrite ahead of it included.
    for name in -g --group --for --for=target; do
        : > "${R}/pa/${name}"; chown "${PROJECTS_USER}:${PROJECTS_USER}" "${R}/pa/${name}"
    done
    cli_stub_reset; drive cli_in "${R}/pa" ai-tools.projects.secrets.lock "$(f yes)" -- -g --for --for=target
    expect "lock hands the helper -g, --for and --for=target after -- as the paths of those names" \
        cli_called ai-tools-secrets "^lock${T}--yes${T}--${T}${R}/pa/-g${T}${R}/pa/--for${T}${R}/pa/--for=target$"
    cli_stub_reset; drive cli_in "${R}/pa" ai-tools.projects.secrets.lock -- "$(f yes)" notes.txt
    expect "an option spelling after -- that names no file is refused with exit 2, no helper" quiet_rc 2
    expect "under its code, naming where an option goes"            out_has_line MSG-K7C7
    cli_stub_reset; drive cli_in "${R}/pa" ai-tools.projects.secrets.unlock ./--for
    expect "unlock ./--for names the file of that name"             cli_called ai-tools-secrets "^unlock${T}--${T}${R}/pa/--for$"
    seed_for "@ ${R}/pa"
    cli_stub_reset; drive cli ai-tools.projects.secrets.lock "$(f for)" "${FOR_USER}" -- "${R}/pa/--for=target"
    expect "control: --for ahead of -- names the operator, and --for=target after it is a path" \
        before ai-tools-allowlist "--print" ai-tools-secrets "^lock${T}--${T}${R}/pa/--for=target$"
    cli_stub_reset; drive cli ai-tools.projects.secrets.lock "$(f for)" "${FOR_USER}" "${R}/pa/notes.txt"
    expect "lock --for reads the target's registry, then runs the helper" \
        before ai-tools-allowlist "--print" ai-tools-secrets "^lock${T}--${T}${R}/pa/notes.txt$"

    # ── L. The operator's umask does not decide what the agent can read ──────────────
    # A create sets its modes outright and a clone is created private and then opened, so neither depends on the umask
    # the operator's shell carries. Both are re-driven under the values a hardened host sets and held to the modes
    # ai-tools(1) states. Restored afterwards, so the coverage check and the teardown run under the pinned 022.
    section "help requests"
    # help_printed: the row exited 0 with one `Usage:` line on stdout and called no helper.
    help_printed() { [[ "${rc}" -eq 0 && "$(grep -c '^Usage:$' <<<"${out}")" -eq 1 ]] && cli_log_empty; }
    # A help request prints the help on stdout, exits 0 and does not call a helper, wherever its flag stands; the rows
    # of each command's own section are the control that the same command without the flag reaches the recorder.
    for key in ai-tools.projects.list ai-tools.projects.create ai-tools.projects.claim ai-tools.projects.unclaim \
            ai-tools.projects.remove.inplace ai-tools.projects.disable ai-tools.projects.enable \
            ai-tools.projects.clone ai-tools.projects.push ai-tools.projects.lockdown ai-tools.projects.handback \
            ai-tools.projects.secrets.lock ai-tools.projects.secrets.unlock \
            ai-tools.providers ai-tools.status ai-tools.audit ai-tools.stop; do
        argument=("${R}/pa")
        case "${key}" in ai-tools.projects.list|ai-tools.providers|ai-tools.status|ai-tools.audit|ai-tools.stop) argument=() ;; esac
        for flag in --help -h; do
            cli_stub_reset; drive cli_stdout "${key}" "${argument[@]}" "${flag}"
            expect "${key} ${flag} prints its help and calls no helper" help_printed
        done
    done
    for key in ai-tools.projects.help ai-tools.providers.help; do
        cli_stub_reset; drive cli_stdout "${key}"
        expect "${key} prints the help and calls no helper" help_printed
    done
    # A `--for` run's help request exits ahead of the snapshot, the run's first sudo, and a help flag in `--for`'s value
    # slot is the help request itself; another option there stays the refusal.
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim . --help "$(f for)" "${FOR_USER}"
    expect "a --for run's help request prints and reaches no helper" help_printed
    cli_stub_reset; drive cli_stdout ai-tools.projects.claim "$(f for)" --help
    expect "a help flag as --for's value is the help request" help_printed
    cli_stub_reset; drive cli_flag_first ai-tools.projects.claim "$(f for)" -h
    expect "-h as --for's value ahead of the command is the help request" quiet_rc 0
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" -x
    expect "another option as --for's value stays refused, with no helper" quiet_rc 1
    assert_msg MSG-B4G2 "${out}" "another option as --for's value is the --for refusal"
    # A help flag ahead of an invalid or a missing `--for` value is the help request; behind `--` it is an argument.
    cli_stub_reset; drive cli ai-tools.projects.claim --help "$(f for)" -x
    expect "a help flag ahead of an invalid --for value is the help request" help_printed
    cli_stub_reset; drive cli ai-tools.projects.claim --help "$(f for)"
    expect "a help flag ahead of a missing --for value is the help request" help_printed
    cli_stub_reset; drive cli ai-tools.projects.claim "$(f for)" -- --help
    expect "-- as --for's value is not a value, and a help flag behind it leaves the refusal" quiet_rc 1
    assert_msg MSG-B4G2 "${out}" "-- as --for's value is the --for refusal"
    cli_stub_reset; drive cli ai-tools.projects.claim --help "$(f for)" --
    expect "a help flag ahead of --for and a -- after it is the help request" help_printed
    # `--version` in the first slot is the version whatever help flag follows; a `--for` beside it is checked
    # as anywhere.
    cli_stub_reset; drive cli ai-tools.version --help
    expect "--version --help prints the version line" \
        test "${rc}" -eq 0 -a "$(grep -cE '^ai-tools [^-[:space:]][^[:space:]]*$' <<<"${out}")" -eq 1
    cli_stub_reset; drive cli ai-tools.version "$(f for)" -x
    expect "--version beside an invalid --for value is the --for refusal, with no helper" quiet_rc 1
    assert_msg MSG-B4G2 "${out}" "--version beside an invalid --for value is the --for refusal"
    # Every argument after `--` reaches the verb as typed, `--for` among them, so the verb's own parser answers it:
    # claim does not take `--` and refuses it.
    cli_stub_reset; drive cli ai-tools.projects.claim -- --help "$(f for)" -x
    expect "a help flag and --for behind -- are the verb's arguments, which claim refuses, with no helper" quiet_rc 2
    assert_msg MSG-J2A7 "${out}" "a help flag and --for behind -- are the verb's arguments"
    # The incident rung runs without help.lib.sh: a copy of the deployed CLI whose library path names an absent file
    # still reaches the stop helper for a stop with no help flag, and refuses every other line at exit 3 with no helper.
    nohelp_cli="${CLI_STUB_PATH}/ai-tools-nohelp"
    sed "s#^readonly HELP_LIB=.*#readonly HELP_LIB=${CLI_STUB_PATH}/absent-help.lib.sh#" "${CLI}" > "${nohelp_cli}"
    chmod 0755 "${nohelp_cli}"
    if ! grep -qF "readonly HELP_LIB=${CLI_STUB_PATH}/absent-help.lib.sh" "${nohelp_cli}"; then
        fail "the copy of the CLI does not carry the rewritten help library path, so its rows prove nothing"
    else
        cli_stub_reset; RUN_CLI="${nohelp_cli}" drive cli ai-tools.stop "$(f dry-run)"
        expect "without help.lib.sh, stop --dry-run reaches the stop helper" cli_called ai-tools-stop "^$(f dry-run)$"
        cli_stub_reset; RUN_CLI="${nohelp_cli}" drive cli ai-tools.projects.list
        expect "without help.lib.sh, the listing refuses at exit 3 with no helper" quiet_rc 3
        cli_stub_reset; RUN_CLI="${nohelp_cli}" drive cli ai-tools.stop --help
        expect "without help.lib.sh, stop --help refuses at exit 3 with no helper" quiet_rc 3
    fi
    # A help request on an unknown path is the unknown-command refusal, exit 2, with no helper.
    cli_stub_reset; drive run_in "${R}" projects bogus --help
    expect "a help request on an unknown path is refused with exit 2 and no helper" quiet_rc 2
    assert_msg MSG-S2H5 "${out}" "a help request on an unknown path is the unknown-command refusal"

    section "umask independence"
    has_bits() { (( ( 8#$(stat -c '%a' "$1") & 8#$2 ) == 8#$2 )); }
    for u in 077 027 002; do
        umask "${u}"
        seed; drive cli ai-tools.projects.create "${R}/new-${u}"
        expect "create under umask ${u} exits 0"                        rc_is 0
        expect "create under umask ${u}: the directory is 750"          test "$(perm "${R}/new-${u}")" = 750
        expect "create under umask ${u}: the README is 640"             test "$(perm "${R}/new-${u}/README.md")" = 640
        expect "create under umask ${u}: .git is group r-x"             has_bits "${R}/new-${u}/.git" 050
        expect "create under umask ${u}: .git holds no group write or other bits" \
            test -z "$(find "${R}/new-${u}/.git" -perm /g=w,o=rwx -print -quit)"
        if ${HAVE_SBROOT}; then
            RUN_EXTRA_ENV=(PATH="${R}/selinux-off-bin:${CLI_STUB_PATH}:/usr/local/bin:/usr/bin:/bin")
            seed; drive cli ai-tools.projects.clone "$(f dir)" "${N_CL[${u}]}" "${SRC}"
            RUN_EXTRA_ENV=()
            expect "clone under umask ${u} exits 0"                     rc_is 0
            expect "clone under umask ${u}: the clone root is 770"      test "$(perm "${SBROOT}/${N_CL[${u}]}")" = 770
            expect "clone under umask ${u}: the clone root is setgid"   has_bits "${SBROOT}/${N_CL[${u}]}" 2000
            expect "clone under umask ${u}: a checked-out file is 660"  test "$(perm "${SBROOT}/${N_CL[${u}]}/README.md")" = 660
        fi
    done
    umask 022
}

# ── Both spellings ────────────────────────────────────────────────────────────────
# Fresh fixtures and every row once per spelling. The harness counters accumulate across the passes, and the trace
# of each pass is its own file, so a spelling's outcomes compare with the `develop` trace on their own.
read -ra spellings <<<"${AI_TOOLS_CLI_SPELLING:-collection option}"
for spelling in "${spellings[@]}"; do
    section "spelling: ${spelling}"
    AI_TOOLS_CLI_SPELLING="${spelling}"
    TRACE="${TRACE_BASE:+${TRACE_BASE}.${spelling}}"; trace_seq=0
    make_fixtures
    drive_rows "${spelling}"
done
AI_TOOLS_CLI_SPELLING=collection

# ── K. Coverage: every documented option has a row here ──────────────────────────
section "coverage against ai-tools(1)"
MAN="${ROOT}/src/usr/local/share/man/man1/ai-tools.1"
if [[ ! -r "${MAN}" ]]; then
    MAN="/usr/local/share/man/man1/ai-tools.1"; [[ -r "${MAN}" ]] || MAN="/usr/local/share/man/man1/ai-tools.1.gz"
fi
if [[ ! -r "${MAN}" ]]; then
    skip "coverage" "no ai-tools(1) source or installed page"
else
    read_man() { case "$1" in *.gz) zcat "$1" ;; *) cat "$1" ;; esac | sed 's/\\-/-/g'; }
    man_section() { read_man "$1" | awk -v s=".SH $2" '$0==s{f=1;next} /^\.SH /{f=0} f'; }
    # Options are the long tokens on the OPTIONS headings plus the ones on COMMANDS headings at any depth, less the two
    # options answered as commands, which the command keys `help` and `version` drive.
    documented="$( { man_section "${MAN}" OPTIONS | grep -E '^\.(B|BR|BI) ' | grep -oE -- '--[a-z][a-z-]+';
                     man_section "${MAN}" COMMANDS | awk '
                        /^\.RS/{d++; next} /^\.RE/{if (d>0) d--; next} /^\.TP/{want=1; next}
                        want && /^\.(B|BR|BI) /{ line=$0
                            while (match(line, /--[a-z][a-z-]+/)) {
                                print substr(line, RSTART, RLENGTH); line=substr(line, RSTART+RLENGTH) }
                            want=0 }'; } | sort -u \
                   | comm -23 - <(printf '%s\n' "$(cli_cmd_text ai-tools.help)" "$(cli_cmd_text ai-tools.version)" | sort -u))"
    # The keys this file drives: every literal `$(f <key>)`, plus the keys of each `for k in ...` loop over flags. A key
    # reaches the table through cli_flag, so a typo does not yield a token.
    used="$( { grep -oE '\$\(f [a-z.-]+\)' "${BASH_SOURCE[0]}" | awk '{print $2}' | tr -d ')';
               grep -oE '^[[:space:]]*for k in [a-z. -]+; do' "${BASH_SOURCE[0]}" \
                   | sed 's/^[[:space:]]*for k in //; s/; do$//' | tr ' ' '\n'; } \
            | sort -u | while read -r k; do cli_flag "${k}" 2>/dev/null && printf '\n'; done | grep -E '^--' | sort -u)"
    unrowed="$(comm -23 <(printf '%s\n' "${documented}") <(printf '%s\n' "${used}"))"
    stale="$(comm -13 <(printf '%s\n' "${documented}") <(printf '%s\n' "${used}"))"
    if [[ -z "${documented}" ]]; then
        fail "could not extract any option from ${MAN}"
    elif [[ -n "${unrowed}" ]]; then
        fail "option(s) ai-tools(1) documents with no row in this file: $(tr '\n' ' ' <<<"${unrowed}")"
    else
        pass "every option ai-tools(1) documents has a row here ($(wc -l <<<"${documented}") options)"
    fi
    if [[ -n "${stale}" ]]; then
        fail "option(s) driven here that ai-tools(1) no longer documents: $(tr '\n' ' ' <<<"${stale}")"
    else
        pass "no row drives an option the page does not document"
    fi
fi

finish
