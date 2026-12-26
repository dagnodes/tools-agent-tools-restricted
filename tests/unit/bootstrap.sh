#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/bootstrap.sh
# Unit test for report_shadowed_operators -- the lines `ai-tools-admin system bootstrap` closes with when an enrolled
# operator's shell would run an agent of the launcher's name from somewhere other than /usr/local/bin.
#
# What gives it teeth is that this report is the last thing said before a host is treated as ready. A run that named
# nobody on a shadowed host would state readiness over an operator whose next `claude` starts an UNCONFINED session
# as them, and one that named an account on every host would be read past. So both directions are driven, and so is
# what the report tells the operator to do: the message names the account, the launcher and the binary that wins,
# and the two ways out are the enrolment command that ranks the wrapper first and the path to remove.
#
# The reading underneath it is path-order.lib.sh's and is pinned in unit/path-order.sh; what this file covers is
# the composition -- which operators are asked about, what is printed per record, that finding a fault does not become
# this command's exit status, and that no init file is written.
#
# The helper is SOURCED, not run: it stops at the guard before its provisioning, so one function is driven
# with no toolchain to install. Each case runs in its own bash, because the helper and the harness both declare
# SANDBOX_USER readonly. The libraries are sourced BEFORE the stubs, so the include guard makes the helper's own
# `source` a no-op and the stubs stand; the helper reads them at their installed paths, so a host without them skips
# rather than driving a different library.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER="/usr/local/libexec/ai-tools/ai-tools-bootstrap"
[[ -r "${HELPER}" ]] || HELPER="${ROOT}/src/usr/local/libexec/ai-tools/ai-tools-bootstrap.sh"
PATH_ORDER_LIB="/usr/local/lib/ai-tools/path-order.lib.sh"
OPERATOR_LIB="/usr/local/lib/ai-tools/operator.lib.sh"
# Where a second agent of the wrapper's name is found on a real host. This project's wrapper is /usr/local/bin/claude;
# what can win ahead of it is the operator's own `npm i -g` under their nvm, or the vendor package's /usr/bin/claude --
# the same file as /bin/claude, which is the spelling the reading prints where /bin is the usr-merge symlink and PATH
# carries that form. Each is outside /usr/local/bin, so each shadows the wrapper, and the report names the one the shell
# would run.
SHADOW_NVM="/home/op/.nvm/versions/node/v22.0.0/bin/claude"
SHADOW_PKG="/usr/bin/claude"
SHADOW_MERGED="/bin/claude"

section "ai-tools-admin system bootstrap: the shadowed-operator report (unit)"

if [[ ! -r "${HELPER}" ]]; then
    skip "shadowed-operator report" "helper not readable (neither installed nor in a checkout)"
    finish; exit
fi
if [[ ! -r "${PATH_ORDER_LIB}" || ! -r "${OPERATOR_LIB}" ]]; then
    skip "shadowed-operator report" "the helper reads ${PATH_ORDER_LIB} and ${OPERATOR_LIB}, which this host has not deployed"
    finish; exit
fi

mktestdir
READ_MARKER="${TESTDIR}/read-was-taken"
WRITE_MARKER="${TESTDIR}/init-was-rewritten"

# run_report <stub-code> -- drive one case and echo everything it said, with the function's own status on a last `rc=`
# line. The stubs land between the libraries and the helper, which is the one order in which they survive: sourced first
# they would be overwritten, and sourced after the helper they would not be in place when it runs.
run_report() {
    bash -c '
        set -euo pipefail
        # shellcheck source=/dev/null
        source "$1"
        # shellcheck source=/dev/null
        source "$2"
        eval "$4"
        # shellcheck source=/dev/null
        source "$3"
        declare -F report_shadowed_operators >/dev/null 2>&1 \
            || { printf "NO SUCH FUNCTION\n"; exit 0; }
        rc=0
        report_shadowed_operators || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${PATH_ORDER_LIB}" "${OPERATOR_LIB}" "${HELPER}" "$1" 2>&1 || true
}

# The stubs a case composes from. `stub_reading <state> <users> <winner>` answers for the named accounts
# with that winner and leaves every other account reading as a host whose ordering is right, so a case states
# which accounts are shadowed and by which binary rather than restating the reading. Each recording that a reading was
# taken at all, which is what (F) asserts the absence of.
stub_operators() { printf 'ai_tools_operator__load_operators() { AI_TOOLS_OPERATOR__OPERATORS=(%s); }\n' "$*"; }
stub_unenrolled() { printf 'ai_tools_operator__load_operators() { AI_TOOLS_OPERATOR__OPERATORS=(); return 1; }\n'; }
stub_reading() {
    printf '
ai_tools_path_order__read_user() {
    : > "%s"
    AI_TOOLS_PATH_ORDER__WINNERS=( "claude=${AI_TOOLS_PATH_ORDER__WRAPPER_DIR}/claude" )
    AI_TOOLS_PATH_ORDER__SHADOW=""
    AI_TOOLS_PATH_ORDER__STATE=%s
    for _shadowed in %s; do
        [[ "$1" == "${_shadowed}" ]] || continue
        AI_TOOLS_PATH_ORDER__SHADOW="%s"
        AI_TOOLS_PATH_ORDER__WINNERS=( "claude=${AI_TOOLS_PATH_ORDER__SHADOW}" )
        AI_TOOLS_PATH_ORDER__STATE=shadowed
        return 1
    done
    return 0
}
ai_tools_path_order__repoint_user() { : > "%s"; }
' "${READ_MARKER}" "${1:-wired}" "${2:-}" "${3:-}" "${WRITE_MARKER}"
}

# ── (A) Each shape of shadowing binary is named, as the shell would print it ──────────────────
out="$(run_report "$(stub_operators op; stub_reading wired op "${SHADOW_NVM}")")"
if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
    fail "the helper does not define report_shadowed_operators when sourced"
    finish; exit 1
fi
for winner in "${SHADOW_NVM}" "${SHADOW_PKG}" "${SHADOW_MERGED}"; do
    out="$(run_report "$(stub_operators op; stub_reading wired op "${winner}")")"
    assert_msg MSG-K2D4 "${out}" "an agent at ${winner} is reported at its own message code"
    if grep -qF "operator op who types claude would run ${winner}" <<<"${out}"; then
        pass "the message names the account, the launcher and ${winner}"
    else
        fail "the message does not name what the operator has to act on (${out})"
    fi
done

# ── (B) Both ways out are named, against the vendor package's own path ───────────────────────
out="$(run_report "$(stub_operators op; stub_reading wired op "${SHADOW_PKG}")")"
if grep -qF "atr admin operators add op" <<<"${out}"; then
    pass "the first way out is the enrolment command that ranks the wrapper first"
else
    fail "the report does not name the command that fixes the ordering (${out})"
fi
if grep -qF "or remove that install:        ${SHADOW_PKG}" <<<"${out}"; then
    pass "the second way out names the install to remove"
else
    fail "the report does not offer removing the agent that wins (${out})"
fi

# ── (C) A fault the host owns is not this command's exit status ──────────────────────────────
# The provisioning succeeded; what the report found is a state of the operator's shell, and a non-zero status here would
# report the toolchain install as failed.
if grep -qx 'rc=0' <<<"${out}"; then
    pass "a report that found a shadowed operator still returns 0"
else
    fail "the report returned non-zero for a fault it only reports ($(grep '^rc=' <<<"${out}"))"
fi

# ── (D) It does not rewrite an init file ─────────────────────────────────────────────────────────────
# `operators add` is this project's one writer of the guard line, behind its confirm; a report that repointed on its own
# would edit an operator's home without asking.
if [[ ! -e "${WRITE_MARKER}" ]]; then
    pass "the report does not reach an init-file write"
else
    fail "the report called the repoint, which belongs to operators add"
fi

# ── (E) Every enrolled operator is asked about ───────────────────────────────────────────────
out="$(run_report "$(stub_operators op two; stub_reading wired "op two" "${SHADOW_PKG}")")"
if [[ "$(grep -c '^MSG-K2D4$' <<<"${out}")" -eq 2 ]]; then
    pass "each shadowed operator is named by a record of its own"
else
    fail "the report does not carry one record per shadowed operator (${out})"
fi

# ── (F) Every other state is silence ─────────────────────────────────────────────────────────
# A host whose ordering is right, and one whose reading could not be taken, are the runs an operator sees most; a line
# on either teaches them to read past the one that matters.
for state in wired clear unknown; do
    out="$(run_report "$(stub_operators op; stub_reading "${state}" "" "")")"
    if grep -q 'MSG-K2D4' <<<"${out}"; then
        fail "named an operator whose ordering read as ${state}"
        break
    fi
done
if ! grep -q 'MSG-K2D4' <<<"${out}"; then
    pass "an operator who reaches the wrapper is named by no line, whatever the state"
fi

# ── (G) An unenrolled host asks about nobody ─────────────────────────────────────────────────
# Bootstrap runs before the first enrolment as often as after it, and a reading is a login shell per account:
# with no operator recorded there is no account to read and none to name.
rm -f "${READ_MARKER}"
out="$(run_report "$(stub_unenrolled; stub_reading wired op "${SHADOW_PKG}")")"
if grep -q 'MSG-K2D4' <<<"${out}"; then
    fail "named an operator on a host that has enrolled none (${out})"
elif [[ -e "${READ_MARKER}" ]]; then
    fail "took a login-shell reading with no operator enrolled"
else
    pass "an unenrolled host is neither read nor reported on"
fi

# ── choose_agents: which agents the run provisions, decided before the first network step ─────
# No agent ships enabled, so this is the step that makes a host run one, and every input it reads is driven in its fail
# direction: an unanswered menu, "none" chosen, and an untrusted config each leave the key unwritten and the run at exit
# 0 (Node alone); an unknown `--agents` name refuses with the key unwritten; a present key is not asked about and a key
# naming more than one agent gets the shared-account notice once; the chosen or given names land in the file
# the resolver reads; and the step after the choice ends the run on an empty set the configuration did not ask
# for, the state in which the residue removal would otherwise read every installed agent as disabled. The manifests are
# a synthetic pair (no shipped agent is named, so a literal name in the code path fails here), root-owned because
# the resolver trusts root-owned manifests alone -- so this section runs as root and skips otherwise. The menu is
# stubbed: a drawn menu would block on /dev/tty, and which index it returns is the library's own test (unit/msg.sh).
section "ai-tools-admin system bootstrap: the agent choice (unit)"

PROVIDERS_LIB="/usr/local/lib/ai-tools/providers.lib.sh"
MSG_LIB="/usr/local/lib/ai-tools/msg.lib.sh"
if [[ "${EUID}" -ne 0 ]]; then
    skip "agent choice" "the resolver trusts root-owned manifests alone; run as root"
elif [[ ! -r "${PROVIDERS_LIB}" || ! -r "${MSG_LIB}" ]]; then
    skip "agent choice" "the helper reads ${PROVIDERS_LIB} and ${MSG_LIB}, which this host has not deployed"
else
    AGENTS_DIR="${TESTDIR}/agents.d"
    CONF_DIR="${TESTDIR}/etc"
    CONF="${CONF_DIR}/operator.conf"
    PICK_MARKER="${TESTDIR}/menu-was-drawn"
    install -d -o root -g root -m 755 "${AGENTS_DIR}" "${CONF_DIR}"
    printf 'npm_package=@acme/experimental\nlauncher=acme\ndisplay_name=Acme\ndefault_enable=no\n' > "${AGENTS_DIR}/acme.conf"
    printf 'npm_package=@acme/beta\nlauncher=beta\ndisplay_name=Beta\ndefault_enable=no\n'         > "${AGENTS_DIR}/beta.conf"
    chmod 0644 "${AGENTS_DIR}"/*.conf
    export AI_TOOLS_AGENTS_DIR="${AGENTS_DIR}" AI_TOOLS_OPERATOR_CONF="${CONF}"

    # The shipped template's shape: the key commented under its block, so an in-place rewrite is observable.
    seed_conf() {
        rm -f "${PICK_MARKER}"
        printf '%s\n' '# host options' 'OPERATORS="op"' '' '# The agents this host runs.' "${1:-#AI_TOOLS_AGENTS=\"\"}" > "${CONF}"
        chmod 0644 "${CONF}"; chown root:root "${CONF}"
    }
    # stub_pick <index|none> : the menu answers <index>, or ends unanswered (no terminal, closed input, three misses)
    # on `none`. Either way it records that it was drawn, which is what the not-asked cases assert against.
    stub_pick() {
        printf 'ai_tools_msg__pick() { : > "%s"; [[ "%s" == none ]] && return 1; printf "%%s" "%s"; }\n' \
            "${PICK_MARKER}" "$1" "$1"
        printf 'ai_tools_msg__block() { :; }\n'
    }
    # run_choose <stub-code> <requested> : drive choose_agents in its own bash and echo what it said,
    # with the function's status on a last `rc=` line -- absent when a die ended the shell. The libraries are sourced
    # before the stubs, so the helper's own require_msg_lib re-source is a no-op under the include guard and the stub
    # stands.
    run_choose() {
        bash -c '
            set -euo pipefail
            # shellcheck source=/dev/null
            source "$1"
            # shellcheck source=/dev/null
            source "$2"
            eval "$4"
            # shellcheck source=/dev/null
            source "$3"
            declare -F choose_agents >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
            rc=0
            choose_agents "$5" || rc=$?
            printf "rc=%s\n" "${rc}"
        ' _ "${PROVIDERS_LIB}" "${MSG_LIB}" "${HELPER}" "$1" "$2" 2>&1 || true
    }
    # key_value : the names AI_TOOLS_AGENTS holds, read through the list grammar and joined by a space.
    key_value() { bash -c 'source "$1"; names=(); ai_tools_conf__read_kind_list names "$2" AI_TOOLS_AGENTS; printf "%s" "${names[*]-}"' _ "${PROVIDERS_LIB}" "${CONF}" 2>/dev/null || true; }
    key_present() { grep -qE '^[[:space:]]*AI_TOOLS_AGENTS[[:space:]]*=' "${CONF}"; }

    # ── (H) An unanswered menu does not enable an agent and does not fail the run ─────────────
    seed_conf
    out="$(run_choose "$(stub_pick none)" "")"
    if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
        fail "the helper does not define choose_agents when sourced"
    else
        assert_msg MSG-X3M9 "${out}" "an unanswered menu is reported as no agent chosen"
        if grep -qx 'rc=0' <<<"${out}" && ! key_present && [[ -e "${PICK_MARKER}" ]]; then
            pass "an unanswered menu leaves the key unwritten and returns 0 (Node alone)"
        else
            fail "unanswered menu: $(grep '^rc=' <<<"${out}" || echo 'no rc'), key present=$(key_present && echo yes || echo no), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no)"
        fi
        if grep -qF 'atr admin system bootstrap' <<<"${out}"; then
            pass "the warning names the re-run"
        else
            fail "the warning does not name the re-run (${out})"
        fi

        # ── (I) The chosen agent is written in place, and one agent does not draw a notice ─────
        seed_conf
        out="$(run_choose "$(stub_pick 2)" "")"
        if grep -qx 'rc=0' <<<"${out}" && [[ "$(key_value)" == "beta" ]]; then
            pass "the chosen option's agent is written as AI_TOOLS_AGENTS"
        else
            fail "chose 2 (beta): $(grep '^rc=' <<<"${out}" || echo 'no rc'), key '$(key_value)' (${out})"
        fi
        if [[ "$(grep -c 'AI_TOOLS_AGENTS' "${CONF}")" -eq 1 && "$(wc -l < "${CONF}")" -eq 5 ]]; then
            pass "the commented default is rewritten in place under its comment block"
        else
            fail "the write did not land in place: $(tr '\n' '|' < "${CONF}")"
        fi
        if grep -qx 'AI_TOOLS_AGENTS=\[agent-beta\]' "${CONF}"; then
            pass "the chosen agent is written in the bracketed list form, with its kind prefix"
        else
            fail "the key is not written as AI_TOOLS_AGENTS=[agent-beta]: $(grep AI_TOOLS_AGENTS "${CONF}")"
        fi
        if ! grep -q 'MSG-C8W2' <<<"${out}"; then
            pass "one agent chosen draws no shared-account notice"
        else
            fail "a single agent drew the shared-account notice"
        fi

        # ── (N) "None now" is the last option and does not enable an agent ───────────────────
        seed_conf
        out="$(run_choose "$(stub_pick 3)" "")"
        assert_msg MSG-X3M9 "${out}" "the none option is reported as no agent chosen"
        if grep -qx 'rc=0' <<<"${out}" && ! key_present; then
            pass "the none option leaves the key unwritten and returns 0"
        else
            fail "none option: $(grep '^rc=' <<<"${out}" || echo 'no rc'), key present=$(key_present && echo yes || echo no)"
        fi

        # ── (J) A present key is the operator's declaration: no menu ─────────────────────────
        seed_conf 'AI_TOOLS_AGENTS="agent-acme"'
        out="$(run_choose "$(stub_pick 2)" "")"
        if grep -qx 'rc=0' <<<"${out}" && [[ ! -e "${PICK_MARKER}" && "$(key_value)" == "acme" ]]; then
            pass "a key naming one agent is left as written and no menu is drawn"
        else
            fail "present key: $(grep '^rc=' <<<"${out}" || echo 'no rc'), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no), key '$(key_value)'"
        fi
        if ! grep -q 'MSG-C8W2' <<<"${out}"; then
            pass "a key naming one agent draws no shared-account notice"
        else
            fail "a single-agent key drew the shared-account notice"
        fi

        # ── (K) A key naming more than one agent gets the notice, once, and no menu ──────────
        seed_conf 'AI_TOOLS_AGENTS="agent-acme agent-beta"'
        out="$(run_choose "$(stub_pick 2)" "")"
        assert_msg MSG-C8W2 "${out}" "a key naming two agents draws the shared-account notice"
        if [[ "$(grep -c '^MSG-C8W2$' <<<"${out}")" -eq 1 && ! -e "${PICK_MARKER}" && "$(key_value)" == "acme beta" ]]; then
            pass "the notice is printed once, the key is left as written, no menu is drawn"
        else
            fail "two-agent key: notices=$(grep -c '^MSG-C8W2$' <<<"${out}"), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no), key '$(key_value)'"
        fi

        # The bracketed form of the same key is the same declaration.
        seed_conf 'AI_TOOLS_AGENTS=[agent-acme, agent-beta]'
        out="$(run_choose "$(stub_pick 2)" "")"
        if [[ "$(grep -c '^MSG-C8W2$' <<<"${out}")" -eq 1 && ! -e "${PICK_MARKER}" && "$(key_value)" == "acme beta" ]]; then
            pass "a bracketed key naming two agents is read the same: one notice, no menu"
        else
            fail "bracketed two-agent key: notices=$(grep -c '^MSG-C8W2$' <<<"${out}"), key '$(key_value)'"
        fi

        # ── (L) `--agents` writes the names given, notice once, no menu ───────────────────────
        seed_conf
        out="$(run_choose "$(stub_pick 2)" "beta,acme")"
        if grep -qx 'rc=0' <<<"${out}" && [[ "$(key_value)" == "beta acme" && ! -e "${PICK_MARKER}" ]]; then
            pass "--agents writes both names in the shared list grammar and draws no menu"
        else
            fail "--agents beta,acme: $(grep '^rc=' <<<"${out}" || echo 'no rc'), key '$(key_value)', drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no)"
        fi
        if [[ "$(grep -c '^MSG-C8W2$' <<<"${out}")" -eq 1 ]]; then
            pass "--agents naming two agents draws the shared-account notice once"
        else
            fail "--agents naming two agents drew the notice $(grep -c '^MSG-C8W2$' <<<"${out}") time(s)"
        fi
        seed_conf 'AI_TOOLS_AGENTS="agent-acme agent-beta"'
        out="$(run_choose "$(stub_pick 2)" "acme")"
        if grep -qx 'rc=0' <<<"${out}" && [[ "$(key_value)" == "acme" ]] && ! grep -q 'MSG-C8W2' <<<"${out}"; then
            pass "--agents replaces a present key with the names given, and one name draws no notice"
        else
            fail "--agents acme over a two-agent key: key '$(key_value)' (${out})"
        fi
        # Both spellings are accepted on the command line, and the file takes the prefixed one either way.
        seed_conf
        out="$(run_choose "$(stub_pick 2)" "agent-beta,acme")"
        if grep -qx 'rc=0' <<<"${out}" && grep -qx 'AI_TOOLS_AGENTS=\[agent-beta, agent-acme\]' "${CONF}"; then
            pass "--agents agent-beta,acme is written as [agent-beta, agent-acme]"
        else
            fail "--agents agent-beta,acme: $(grep AI_TOOLS_AGENTS "${CONF}") (${out})"
        fi

        # ── (M) An unknown `--agents` name refuses with the key unwritten ────────────────────
        seed_conf
        out="$(run_choose "$(stub_pick 2)" "acme,bogus")"
        assert_msg MSG-M2N6 "${out}" "a name with no installed manifest is refused under its code"
        if ! grep -q '^rc=' <<<"${out}" && ! key_present && [[ ! -e "${PICK_MARKER}" ]]; then
            pass "the refusal ends the run with the key unwritten and no menu drawn"
        else
            fail "unknown name: $(grep '^rc=' <<<"${out}" || echo 'run ended'), key present=$(key_present && echo yes || echo no), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no)"
        fi
        if grep -qF 'bogus' <<<"${out}" && grep -qF 'acme beta' <<<"${out}"; then
            pass "the refusal names the unknown name and the installed set"
        else
            fail "the refusal does not name what was unknown against what is installed (${out})"
        fi
        seed_conf
        out="$(run_choose "$(stub_pick 2)" ",")"
        assert_msg MSG-X8K6 "${out}" "a value naming no agent is refused as a valueless --agents"
        # An argument takes the plain list form alone: a bracket is refused by name, with the key unwritten.
        for value in '[acme,beta]' '[acme' 'acme]' '[acme, beta]'; do
            seed_conf
            out="$(run_choose "$(stub_pick 2)" "${value}")"
            if grep -qx MSG-Y7B6 <<<"${out}" && ! grep -q '^rc=' <<<"${out}" && ! key_present; then
                pass "--agents ${value} is refused as a bracketed argument, the key unwritten"
            else
                fail "--agents ${value}: not refused under MSG-Y7B6 with the key unwritten (${out})"
            fi
        done

        # ── (O) An untrusted operator.conf is neither asked about nor written ────────────────
        seed_conf
        chmod 0666 "${CONF}"
        out="$(run_choose "$(stub_pick 2)" "")"
        if grep -qx 'rc=0' <<<"${out}" && [[ ! -e "${PICK_MARKER}" ]] && ! key_present; then
            pass "an untrusted operator.conf draws no menu and takes no write"
        else
            fail "untrusted config: $(grep '^rc=' <<<"${out}" || echo 'no rc'), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no), key present=$(key_present && echo yes || echo no)"
        fi
        chmod 0644 "${CONF}"

        # ── (P) No manifest installed: no menu, Node alone ────────────────────────────────────
        seed_conf
        empty_dir="${TESTDIR}/empty.d"; install -d -o root -g root -m 755 "${empty_dir}"
        out="$(AI_TOOLS_AGENTS_DIR="${empty_dir}" run_choose "$(stub_pick 1)" "")"
        if grep -qx 'rc=0' <<<"${out}" && [[ ! -e "${PICK_MARKER}" ]] && ! key_present; then
            pass "a host with no agent manifest is not asked and provisions Node alone"
        else
            fail "no manifests: $(grep '^rc=' <<<"${out}" || echo 'no rc'), drawn=$([[ -e "${PICK_MARKER}" ]] && echo yes || echo no)"
        fi
        out="$(AI_TOOLS_AGENTS_DIR="${empty_dir}" run_choose "$(stub_pick 1)" "acme")"
        assert_msg MSG-M2N6 "${out}" "--agents on a host with no manifest is refused, naming none installed"

        # ── (R) A list an earlier release wrote bare is rewritten before the choice reads it ─ migrate_provider_lists
        # is the rewrite `system post-upgrade` makes: a list every name of which is installed takes the prefix
        # and the choice then reads it as written; a list naming anything else stays as written, under the code
        # the check reports it with.
        run_migrate() {
            bash -c '
                set -euo pipefail
                # shellcheck source=/dev/null
                source "$1"
                # shellcheck source=/dev/null
                source "$2"
                declare -F migrate_provider_lists >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
                _providers_loaded=1
                migrate_provider_lists
                printf "rc=0\n"
            ' _ "${PROVIDERS_LIB}" "${HELPER}" 2>&1 || true
        }
        seed_conf 'AI_TOOLS_AGENTS=[acme, beta]'
        out="$(run_migrate)"
        if grep -qx 'rc=0' <<<"${out}" && grep -qx 'AI_TOOLS_AGENTS=\[agent-acme, agent-beta\]' "${CONF}" \
                && [[ "$(key_value)" == "acme beta" ]]; then
            pass "a bare list of installed agents is rewritten with the prefix, and reads back as the same agents"
        else
            fail "migrating [acme, beta]: $(grep AI_TOOLS_AGENTS "${CONF}") (${out})"
        fi
        seed_conf 'AI_TOOLS_AGENTS=[acme, ghost]'
        out="$(run_migrate)"
        if grep -qx MSG-S3D8 <<<"${out}" && grep -qx 'AI_TOOLS_AGENTS=\[acme, ghost\]' "${CONF}"; then
            pass "a list naming an agent with no manifest stays as written, under MSG-S3D8"
        else
            fail "migrating [acme, ghost]: $(grep AI_TOOLS_AGENTS "${CONF}") (${out})"
        fi

        # ── (Q) An agent set the configuration did not ask to be empty ends the run ──────────
        # The step after the choice: an invalid list, an untrusted file and a list none of whose names resolved each end
        # the run under its code, before the residue removal could read the empty set; a declared-empty list, an absent
        # key and a resolving list each continue. Rows: <operator.conf line> <mode> <ends|continues>.
        run_refuse() {
            bash -c '
                set -euo pipefail
                # shellcheck source=/dev/null
                source "$1"
                # shellcheck source=/dev/null
                source "$2"
                declare -F refuse_unresolved_agents >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
                _providers_loaded=1
                refuse_unresolved_agents
                printf "rc=0\n"
            ' _ "${PROVIDERS_LIB}" "${HELPER}" 2>&1 || true
        }
        while IFS='|' read -r conf_line conf_mode want; do
            seed_conf "${conf_line}"; chmod "${conf_mode}" "${CONF}"
            out="$(run_refuse)"
            if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
                fail "the helper does not define refuse_unresolved_agents when sourced"; break
            elif [[ "${want}" == ends ]] && grep -qx MSG-M9G5 <<<"${out}" && ! grep -q '^rc=' <<<"${out}"; then
                pass "operator.conf '${conf_line}' (${conf_mode}) ends the run under MSG-M9G5"
            elif [[ "${want}" == continues ]] && grep -qx 'rc=0' <<<"${out}" && ! grep -q MSG-M9G5 <<<"${out}"; then
                pass "operator.conf '${conf_line}' (${conf_mode}) continues the run"
            else
                fail "operator.conf '${conf_line}' (${conf_mode}): expected the run to ${want%s} (${out})"
            fi
        done <<'ROWS'
AI_TOOLS_AGENTS=[acme|0644|ends
AI_TOOLS_AGENTS="agent-acme"|0666|ends
AI_TOOLS_AGENTS=[agent-nosuch]|0644|ends
AI_TOOLS_AGENTS=[acme]|0644|ends
AI_TOOLS_AGENTS=[]|0644|continues
#AI_TOOLS_AGENTS=""|0644|continues
AI_TOOLS_AGENTS=[agent-acme]|0644|continues
ROWS
        chmod 0644 "${CONF}"
    fi
    unset AI_TOOLS_AGENTS_DIR AI_TOOLS_OPERATOR_CONF
fi

# ── offer_launch_requirements: the entrypoint switch, offered only where it holds ───────────────
# The step writes the one operator.conf key that turns a launch into a refusal and is not in force by default
# (AI_TOOLS_REQUIRE_SELINUX is, so it is never offered or written here), so what is pinned is where it may ask
# and what it writes: it asks only on an enforcing host with the ai_tools module loaded and every enabled agent pinned
# (else the next launch of an unpinned agent refuses), leaves a key already present -- either way -- as the operator
# wrote it, does not write an untrusted file, and records a declined offer as `no` so the next run does not ask again.
# getenforce, semodule, the confirm and the enabled set are stubbed; the pins are files in a fixture directory, reached
# through AI_TOOLS_ENTRYPOINT_PIN_DIR. Root, for the trust check.
section "ai-tools-admin system bootstrap: the launch requirements (unit)"

EV_LIB="/usr/local/lib/ai-tools/entrypoint-verify.lib.sh"
if [[ "${EUID}" -ne 0 ]]; then
    skip "launch requirements" "operator.conf is trusted only while root-owned; run as root"
elif [[ ! -r "${PROVIDERS_LIB}" || ! -r "${MSG_LIB}" || ! -r "${EV_LIB}" ]]; then
    skip "launch requirements" "the step reads ${PROVIDERS_LIB}, ${MSG_LIB} and ${EV_LIB}, which this host has not deployed"
else
    REQ_CONF_DIR="${TESTDIR}/req-etc"
    REQ_CONF="${REQ_CONF_DIR}/operator.conf"
    PIN_DIR="${TESTDIR}/pins"
    BLOCK_MARKER="${TESTDIR}/requirements-block-drawn"
    install -d -o root -g root -m 755 "${REQ_CONF_DIR}" "${PIN_DIR}"

    seed_req_conf() {
        rm -f "${BLOCK_MARKER}"
        printf '%s\n' '# host options' 'OPERATORS="op"' '#AI_TOOLS_REQUIRE_SELINUX=yes' '#AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY=yes' "$@" \
            > "${REQ_CONF}"
        chmod 0644 "${REQ_CONF}"; chown root:root "${REQ_CONF}"
    }
    pin() { rm -f "${PIN_DIR}"/*; local a; for a in "$@"; do : > "${PIN_DIR}/${a}"; done; }
    # stub_host <getenforce> <module-listed yes|no> <confirm-status> <agent>... : the host and the answer one case sees.
    stub_host() {
        local mode="$1" listed="$2" answer="$3"; shift 3
        printf '_providers_loaded=1\n'
        printf 'getenforce() { printf "%%s\\n" "%s"; }\n' "${mode}"
        if [[ "${listed}" == yes ]]; then
            printf 'semodule() { printf "%%s\\n" base ai_tools unconfined; }\n'
        else
            printf 'semodule() { printf "%%s\\n" base unconfined; }\n'
        fi
        printf 'ai_tools_msg__block() { : > "%s"; }\n' "${BLOCK_MARKER}"
        printf 'ai_tools_msg__confirm() { return %s; }\n' "${answer}"
        # shellcheck disable=SC2016  # $a expands in the generated stub, not here
        printf 'ai_tools_providers__list_enabled_agents() { local a; for a in %s; do printf "%%s\\t@x/%%s\\t%%s\\n" "$a" "$a" "$a"; done; }\n' "$*"
    }
    run_offer() {
        AI_TOOLS_OPERATOR_CONF="${REQ_CONF}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${PIN_DIR}" bash -c '
            set -euo pipefail
            source "$1"; source "$2"; source "$3"
            eval "$5"
            source "$4"
            declare -F offer_launch_requirements >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
            rc=0; offer_launch_requirements || rc=$?
            printf "rc=%s\n" "${rc}"
        ' _ "${PROVIDERS_LIB}" "${MSG_LIB}" "${EV_LIB}" "${HELPER}" "$1" 2>&1 || true
    }
    req_value() { bash -c 'source "$1"; ai_tools_conf__read "$2" "$3" && printf "%s" "${ai_tools_conf__value}" || printf "<absent>"' \
        _ "${PROVIDERS_LIB}" "${REQ_CONF}" "$1" 2>/dev/null; }

    # (J) enforcing, module loaded, every agent pinned, the offer accepted: the entrypoint key written yes,
    # and the SELinux key -- in force by default -- left absent.
    seed_req_conf; pin alpha beta
    out="$(run_offer "$(stub_host Enforcing yes 0 alpha beta)")"
    if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
        fail "the helper does not define offer_launch_requirements when sourced"
    else
        if [[ -e "${BLOCK_MARKER}" && "$(req_value AI_TOOLS_REQUIRE_SELINUX)" == "<absent>" \
              && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == yes ]] && grep -qx 'rc=0' <<<"${out}"; then
            pass "an accepted offer on an enforcing host writes the entrypoint requirement as yes and leaves the SELinux key absent"
        else
            fail "accepted offer: selinux=$(req_value AI_TOOLS_REQUIRE_SELINUX) verify=$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY) (${out})"
        fi

        # (K) declined: written no, so the next run does not ask again.
        seed_req_conf; pin alpha
        out="$(run_offer "$(stub_host Enforcing yes 1 alpha)")"
        if [[ "$(req_value AI_TOOLS_REQUIRE_SELINUX)" == "<absent>" && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == no ]]; then
            pass "a declined offer records the entrypoint requirement as no"
        else
            fail "declined offer: selinux=$(req_value AI_TOOLS_REQUIRE_SELINUX) verify=$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)"
        fi

        # (L) a key already set, either way, is the operator's and is not asked about.
        seed_req_conf 'AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY=0'; pin alpha
        out="$(run_offer "$(stub_host Enforcing yes 0 alpha)")"
        if [[ ! -e "${BLOCK_MARKER}" && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == 0 ]]; then
            pass "a key the operator already set is left as written and not asked about"
        else
            fail "a present key was asked about or rewritten (${out})"
        fi

        # (M) an agent without a pin: no offer drawn, and the agent is named.
        seed_req_conf; pin alpha
        out="$(run_offer "$(stub_host Enforcing yes 0 alpha beta)")"
        if [[ ! -e "${BLOCK_MARKER}" && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == "<absent>" \
              && "${out}" == *"while beta carries no pin"* ]]; then
            pass "the entrypoint switch is withheld while an enabled agent carries no pin, and the agent is named"
        else
            fail "unpinned agent: verify=$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY) (${out})"
        fi

        # (N) not enforcing, or the module not loaded: no offer drawn and no key written.
        for host in "Permissive yes" "Enforcing no"; do
            seed_req_conf; pin alpha
            # shellcheck disable=SC2086  # the pair is two words on purpose
            out="$(run_offer "$(stub_host ${host} 0 alpha)")"
            if [[ ! -e "${BLOCK_MARKER}" && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == "<absent>" ]]; then
                pass "no offer where confinement is not in force (${host})"
            else
                fail "offered or wrote on a host where confinement is not in force (${host}): ${out}"
            fi
        done

        # (O) an untrusted operator.conf is neither asked about nor written.
        seed_req_conf; pin alpha; chmod 0666 "${REQ_CONF}"
        out="$(run_offer "$(stub_host Enforcing yes 0 alpha)")"
        if [[ ! -e "${BLOCK_MARKER}" && "$(req_value AI_TOOLS_REQUIRE_ENTRYPOINT_VERIFY)" == "<absent>" ]]; then
            pass "an untrusted operator.conf is not asked about or written"
        else
            fail "an untrusted operator.conf was written: ${out}"
        fi
    fi
fi

# ── the preflight: the toolchain's ownership, and a route to the download hosts ──────────────
# Two readings taken before the first step that reads the toolchain as the sandbox account or reaches the network, each
# driven in its fail direction. The ownership check runs over a fixture home whose files the invoker owns: read
# for that owner it is clean, read for an account that owns none of them every path is foreign, so the case holds
# whoever runs the suite. What is asserted is the shape of the report -- the subtree, an owner:group sample, the chown
# that restores the account -- and the status, since the run ends on it. The network check is driven over a stubbed curl
# that records its arguments: an answer of any status is a route, so the probe must not pass `--fail`, and the host
# that did not answer is the one named.
section "ai-tools-admin system bootstrap: the preflight (unit)"

# run_preflight <stub-code> <function> <arg>... : drive one function in its own bash, the stubs defined ahead
# of the helper (it defines neither curl nor find, so they stand), with the function's status on a last `rc=` line.
run_preflight() {
    bash -c '
        set -euo pipefail
        eval "$2"
        # shellcheck source=/dev/null
        source "$1"
        fn="$3"; shift 3
        declare -F "${fn}" >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
        rc=0; "${fn}" "$@" || rc=$?
        printf "rc=%s\n" "${rc}"
    ' _ "${HELPER}" "$1" "$2" "${@:3}" 2>&1 || true
}

PF_HOME="${TESTDIR}/home"
install -d -m 0750 "${PF_HOME}/.nvm/versions/node" "${PF_HOME}/.npm"
printf '# nvm\n' > "${PF_HOME}/.nvm/nvm.sh"
: > "${PF_HOME}/.npm/anonymous-cli-metrics.json"
pf_owner="$(stat -c %U "${PF_HOME}/.nvm/nvm.sh")"; pf_group="$(stat -c %G "${PF_HOME}/.nvm/nvm.sh")"

out="$(run_preflight "" preflight_toolchain_ownership "${PF_HOME}" "${pf_owner}" "${pf_group}")"
if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
    fail "the helper does not define preflight_toolchain_ownership when sourced"
elif grep -qx 'rc=0' <<<"${out}" && ! grep -q 'MSG-C6E2' <<<"${out}"; then
    pass "a toolchain the account owns throughout passes the ownership check in silence"
else
    fail "a clean toolchain: ${out}"
fi
if id nobody >/dev/null 2>&1; then
    out="$(run_preflight "" preflight_toolchain_ownership "${PF_HOME}" nobody nobody)"
    assert_msg MSG-C6E2 "${out}" "a toolchain another account owns is reported under its code"
    if grep -qx 'rc=1' <<<"${out}" && grep -q "under ${PF_HOME}/.nvm are not owned by nobody:nobody: ${pf_owner}:${pf_group} ${PF_HOME}/.nvm" <<<"${out}"; then
        pass "the report names the subtree, the expected owner, and an owner:group sample, and returns 1"
    else
        fail "ownership report: ${out}"
    fi
    if grep -qF "sudo chown -Rh nobody:nobody ${PF_HOME}/.nvm ${PF_HOME}/.npm" <<<"${out}"; then
        pass "the remedy is the chown over every subtree with a foreign path, and nothing was chowned"
    else
        fail "the remedy does not name the chown over the affected subtrees: ${out}"
    fi
    if [[ "$(stat -c %U "${PF_HOME}/.nvm/nvm.sh")" == "${pf_owner}" ]]; then
        pass "the check reports and does not change an owner"
    else
        fail "the check changed the owner of ${PF_HOME}/.nvm/nvm.sh"
    fi
else
    skip "a toolchain another account owns" "no 'nobody' account to read the fixture for"
fi
out="$(run_preflight "" preflight_toolchain_ownership "${TESTDIR}/no-such-home" nobody nobody)"
if grep -qx 'rc=0' <<<"${out}" && ! grep -q 'MSG-C6E2' <<<"${out}"; then
    pass "a home with no toolchain subtree yet (a first run) is not read"
else
    fail "an absent toolchain: ${out}"
fi

CURL_LOG="${TESTDIR}/curl-args"
stub_curl() {  # stub_curl <substring-of-an-unreachable-url> : record every call; answer 7 for that URL, 0 otherwise
    # shellcheck disable=SC2016  # $* expands in the generated stub, not here
    printf 'curl() { printf "%%s\\n" "$*" >> "%s"; [[ -n "%s" && "${*: -1}" == *"%s"* ]] && return 7; return 0; }\n' \
        "${CURL_LOG}" "$1" "$1"
}
# stub_curl_errors: a curl that fails as the real one does for each host -- a handshake the policy refused,
# a certificate it did not accept, with the lines curl prints after the first, a name that did not resolve --
# and answers elsewhere.
# shellcheck disable=SC2016  # expands in the run's own shell
stub_curl_errors='curl() { case "${*: -1}" in
    *npmjs*) printf "curl: (35) TLS connect error: handshake failure\n" >&2; return 35 ;;
    *github*) printf "curl: (60) SSL certificate problem: EE certificate key too weak\nMore details here: https://curl.se/docs/sslcerts.html\n" >&2; return 60 ;;
    *nodejs*) printf "curl: (6) Could not resolve host: nodejs.org\n" >&2; return 6 ;;
    *) return 0 ;; esac; }'
rm -f "${CURL_LOG}"
out="$(run_preflight "$(stub_curl "")" _ai_tools_bootstrap__check_download_hosts https://registry.npmjs.org/ https://nodejs.org/dist/)"
if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
    fail "the helper does not define _ai_tools_bootstrap__check_download_hosts when sourced"
elif grep -qx 'rc=0' <<<"${out}" && ! grep -q 'MSG-S8B6' <<<"${out}"; then
    pass "every host answering passes the network check in silence"
else
    fail "hosts answering: ${out}"
fi
if [[ "$(grep -c . "${CURL_LOG}")" -eq 2 ]] && ! grep -qE -- '(^| )(-f|--fail)( |$)' "${CURL_LOG}" \
        && grep -q -- '--head' "${CURL_LOG}" && grep -q -- '--max-time' "${CURL_LOG}"; then
    pass "each host is asked once, for a HEAD within a timeout, and an error status still counts as an answer (no --fail)"
else
    fail "the probe's shape: $(tr '\n' '|' < "${CURL_LOG}")"
fi
rm -f "${CURL_LOG}"
out="$(run_preflight "$(stub_curl nodejs.org)" _ai_tools_bootstrap__check_download_hosts https://registry.npmjs.org/ https://nodejs.org/dist/)"
assert_msg MSG-S8B6 "${out}" "a host that does not answer is reported under the offline code"
if grep -qx 'rc=1' <<<"${out}" && ! grep -qF 'registry.npmjs.org' <<<"${out}" \
        && grep -qxF 'ai-tools-bootstrap: warn: network: no answer from https://nodejs.org/dist/ -- curl exited 7' <<<"${out}"; then
    pass "the host that did not answer is named alone, with curl's status where curl printed no line, and the check returns 1"
else
    fail "offline warning: ${out}"
fi
out="$(run_preflight "${stub_curl_errors}" _ai_tools_bootstrap__check_download_hosts https://registry.npmjs.org/ https://nodejs.org/dist/ \
    https://raw.githubusercontent.com/nvm-sh/nvm/ https://answers.example/)"
if [[ "$(grep -cx 'MSG-Z8Q9' <<<"${out}")" == 2 && "$(grep -cF 'update-crypto-policies --show' <<<"${out}")" == 2 ]] \
        && grep -qxF 'ai-tools-bootstrap: warn: network: TLS negotiation failed for https://registry.npmjs.org/ -- curl: (35) TLS connect error: handshake failure' <<<"${out}" \
        && grep -qxF 'ai-tools-bootstrap: warn: network: certificate verification failed for https://raw.githubusercontent.com/nvm-sh/nvm/ -- curl: (60) SSL certificate problem: EE certificate key too weak' <<<"${out}"; then
    pass "a TLS negotiation and a certificate check that failed are each named, with curl's first line and the crypto-policy check"
else
    fail "a TLS failure: ${out}"
fi
if grep -qxF 'ai-tools-bootstrap: warn: network: no answer from https://nodejs.org/dist/ -- curl: (6) Could not resolve host: nodejs.org' <<<"${out}" \
        && ! grep -qF 'More details here' <<<"${out}" && ! grep -qF 'answers.example' <<<"${out}"; then
    pass "beside it a name that does not resolve reads as no answer, a host that answers is not named, and curl's later lines are left out"
else
    fail "a mix of failures: ${out}"
fi
if [[ "$(grep -cx 'MSG-S8B6' <<<"${out}")" == 1 ]] && grep -qx 'rc=1' <<<"${out}"; then
    pass "a run that met either failure goes offline once, under the offline code"
else
    fail "the offline return over a mix of failures: ${out}"
fi
if grep -qxF "ai-tools-bootstrap: warn: network: this run skips installing or updating nvm, Node, npm and the agents' packages" <<<"${out}" \
        && grep -qxF 'ai-tools-bootstrap: warn: fix the connection, then re-run: atr admin system bootstrap' <<<"${out}"; then
    pass "the offline warning states what the run skips and the command to run once the connection is fixed"
else
    fail "the offline warning does not state what the run skips: ${out}"
fi

# ── remove_residue: the order it runs in ─────────────────────────────────────────────────────
# The removal of a disabled agent's package sits after the agent choice (it reads the set that choice wrote) and ahead
# of the first network step (the nvm version resolve), so an offline host still cleans up before its npm step fails;
# the refusal of an unresolved set sits between the choice and the removal, which reads the set it would refuse. That is
# a property of the SCRIPT's provisioning sequence, which the sourced-guard keeps this file from running, so it is read
# as source order, the way unit/launcher-target.sh reads the re-link's; the routine itself is driven
# in unit/toolchain.sh. Outside a checkout there is no script to read and the section skips.
section "ai-tools-admin system bootstrap: the residue removal's place in the sequence (unit)"
SCRIPT="${ROOT}/src/usr/local/libexec/ai-tools/ai-tools-bootstrap.sh"
if [[ ! -d "${ROOT}/.git" || ! -r "${SCRIPT}" ]]; then
    skip "the removal precedes the network step" "not a checkout, so the helper cannot be read from the repository"
else
    # Each read ends in `|| true`: under pipefail a grep that matches nothing would end the file here, before the line
    # after it names what moved.
    migrate_line="$(grep -n -m1 -E '^migrate_provider_lists$' "${SCRIPT}" | cut -d: -f1)" || true
    choose_line="$(grep -n -m1 -E '^choose_agents "\$\{REQUESTED_AGENTS\}"' "${SCRIPT}" | cut -d: -f1)" || true
    refuse_line="$(grep -n -m1 -E '^refuse_unresolved_agents$' "${SCRIPT}" | cut -d: -f1)" || true
    remove_line="$(grep -n -m1 -E '^remove_residue$' "${SCRIPT}" | cut -d: -f1)" || true
    resolve_line="$(grep -n -m1 -E '^NVM_VERSION="\$\(resolve_nvm_version\)"' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${migrate_line}" ]]; then
        fail "the provider-list migration is no longer where this reads it"
    elif (( migrate_line < choose_line )); then
        pass "the provider-list migration runs before the agent choice reads the list"
    else
        fail "the provider-list migration (${migrate_line}) runs after the agent choice (${choose_line})"
    fi
    if [[ -z "${choose_line}" || -z "${refuse_line}" || -z "${remove_line}" || -z "${resolve_line}" ]]; then
        fail "the agent choice, the unresolved-set refusal, the removal or the version resolve is no longer where this reads it (choice -> ${choose_line:-none}, refusal -> ${refuse_line:-none}, removal -> ${remove_line:-none}, resolve -> ${resolve_line:-none})"
    elif (( choose_line < refuse_line && refuse_line < remove_line && remove_line < resolve_line )); then
        pass "the unresolved-set refusal follows the agent choice, and the residue removal follows it, before the first network step"
    else
        fail "out of place: choice at ${choose_line}, refusal at ${refuse_line}, removal at ${remove_line}, resolve at ${resolve_line}"
    fi
    # The two preflight checks sit after the refusal and before the residue step, which reads the tree as the account;
    # the install step is gated on the network check's answer.
    ownership_line="$(grep -n -m1 -E '^preflight_toolchain_ownership ' "${SCRIPT}" | cut -d: -f1)" || true
    network_line="$(grep -n -m1 -E '^_ai_tools_bootstrap__check_download_hosts ' "${SCRIPT}" | cut -d: -f1)" || true
    install_line="$(grep -n -m1 -E '^\(\( _online \)\) && ai_tools_sandbox_exec__run_as_sandbox ' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${ownership_line}" || -z "${network_line}" || -z "${install_line}" ]]; then
        fail "the ownership check, the network check or the gated install is no longer where this reads it (ownership -> ${ownership_line:-none}, network -> ${network_line:-none}, install -> ${install_line:-none})"
    elif (( refuse_line < ownership_line && ownership_line < network_line && network_line < remove_line && resolve_line < install_line )); then
        pass "the ownership and network checks follow the refusal and precede the residue step, and the install is gated on the network answer"
    else
        fail "out of place: refusal at ${refuse_line}, ownership at ${ownership_line}, network at ${network_line}, removal at ${remove_line}, install at ${install_line}"
    fi
    # Linger is enabled once the account exists and before any step runs as it: without it the account's slice is
    # stopped between two such steps, and a scope started during that stop is refused.
    useradd_line="$(grep -n -m1 -E '^[[:space:]]+useradd --system ' "${SCRIPT}" | cut -d: -f1)" || true
    linger_line="$(grep -n -m1 -F 'loginctl enable-linger "${SANDBOX_USER}"' "${SCRIPT}" | cut -d: -f1)" || true
    links_line="$(grep -n -m1 -E '^restore_toolchain_links$' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${useradd_line}" || -z "${linger_line}" || -z "${links_line}" ]]; then
        fail "the account creation, the linger step or the link repair is no longer where this reads it (account -> ${useradd_line:-none}, linger -> ${linger_line:-none}, links -> ${links_line:-none})"
    elif (( useradd_line < linger_line && linger_line < links_line && links_line < remove_line && remove_line < install_line )); then
        pass "linger is enabled after the account is created and before the link repair, the residue removal and the install run as it"
    else
        fail "out of place: account at ${useradd_line}, linger at ${linger_line}, links at ${links_line}, removal at ${remove_line}, install at ${install_line}"
    fi
    # The timer stamp is refreshed ahead of linger: a manager linger brings up starts a timer an earlier run enabled,
    # and a stale stamp would start the updater beside this run's toolchain steps.
    # shellcheck disable=SC2016
    stamp_line="$(grep -n -m1 -F 'sudo -u "${SANDBOX_USER}" touch "${SANDBOX_HOME}/${CP_TIMER_STAMP_DIR}/${CP_UPDATE_TIMER_STAMP}"' \
        "${SCRIPT}" | cut -d: -f1)" || true
    # The reconcile places the stamp's directory first.
    reconcile_line="$(grep -n -m1 -E '^reconcile_layout$' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${reconcile_line}" || -z "${stamp_line}" || -z "${linger_line}" ]]; then
        fail "the reconcile, the stamp refresh or the linger step is no longer where this reads it (reconcile -> ${reconcile_line:-none}, stamp -> ${stamp_line:-none}, linger -> ${linger_line:-none})"
    elif (( reconcile_line < stamp_line && stamp_line < linger_line )); then
        pass "the reconcile places the stamp directory and the stamp is refreshed before linger brings the manager up"
    else
        fail "out of place: reconcile at ${reconcile_line}, the first stamp write at ${stamp_line}, linger at ${linger_line}"
    fi
fi

# ── step 2a: an audit that does not verify holds activation ──────────────────────────────────────────────────────
# Step 2a and the closing block that ends the run on it are top-level code, so each is read out of the checkout helper
# and run in a bash that sourced the helper (which stops at its guard, with its emitters defined), the execution route
# and the requirement reader stubbed. An audit that cannot complete, and a verifier that did not run, must hold every
# step that would run or wire the new packages and end the run non-zero; a tamper ends it at once.
section "ai-tools-admin system bootstrap: the signature check holds activation (unit)"
if [[ ! -d "${ROOT}/.git" || ! -r "${SCRIPT}" ]]; then
    skip "the signature check's step" "not a checkout, so the helper cannot be read from the repository"
else
    check_block="$(sed -n '/^# 2a\. Verify the installed toolchain/,/^# 2b\. /p' "${SCRIPT}" | sed '$d')"
    close_block="$(sed -n '/^# A run whose audit held activation ends on it/,/^fi$/p' "${SCRIPT}")"
    if ! grep -q '_activation_hold_reason=' <<<"${check_block}" || ! grep -q 'MSG-P4S4' <<<"${close_block}"; then
        fail "step 2a or the block that ends the run on it is no longer where this reads it"
    else
        # run_check <verifier-status> <required: yes|no>: step 2a, then the closing block; prints what the run said,
        # `held=<state>` once 2a has returned, and `exit=<status>`.
        run_check() {
            # shellcheck disable=SC2016  # the inner shell expands these, not this one
            bash -c '
                source "$1"; set +e
                verifier_status="$4"; required="$5"
                ai_tools_sandbox_exec__run_as_sandbox() { return "${verifier_status}"; }
                ai_tools_npm_verify__is_signature_required() { [[ "${required}" == yes ]]; }
                AI_TOOLS_OPERATOR_CONF=/nonexistent/operator.conf
                _verify_lib=/nonexistent/npm-verify.lib.sh
                trap '"'"'printf "exit=%s\n" "$?"'"'"' EXIT
                set -e; eval "$2"; printf "held=%s\n" "${_activation_hold_reason}"; eval "$3"
            ' _ "${SCRIPT}" "${check_block}" "${close_block}" "$1" "$2" 2>&1
        }
        # expect_check <description> <status> <required> <held|-> <exit> [<line the run prints>]
        expect_check() {
            local out
            out="$(run_check "$2" "$3")" || true
            if grep -qx "exit=$5" <<<"${out}" \
                    && { [[ "$4" == - ]] && ! grep -q '^held=' <<<"${out}" || grep -qx "held=${4/#none/}" <<<"${out}"; } \
                    && { [[ -z "${6:-}" ]] || grep -qx "$6" <<<"${out}"; }; then
                pass "$1 -> held: $4, exit $5${6:+ under $6}"
            else
                fail "$1: expected held '$4', exit $5${6:+ and $6}: $(tr '\n' '|' <<<"${out}")"
            fi
        }
        expect_check "control: the audit verifies" 0 yes none 0
        expect_check "control: the audit cannot complete on a host that declared its registry unsigned" 2 no none 0 \
            MSG-H6A8
        expect_check "an invalid signature" 1 yes - 1 MSG-F3Y2
        expect_check "an audit that cannot complete" 2 yes unverified 1 MSG-P4S4
        for required in yes no; do
            expect_check "a verifier its bound ended (required=${required})" 124 "${required}" not-run 1 MSG-N5T3
        done
        # Each step that would run or wire a package the audit did not clear reads the held state.
        for gate in 'if (( _online )) && [[ ${#_agent_packages[@]} -gt 0 && -z "${_activation_hold_reason}" ]]; then' \
                'if [[ -n "${_node_version}" && -z "${_activation_hold_reason}" ]] \' \
                'if [[ -n "${_node_version}" && -z "${_activation_hold_reason}" ]] && declare -F ai_tools_providers__relink_launcher >/dev/null 2>&1' \
                'if [[ ${#_agent_launchers[@]} -gt 0 && -z "${_activation_hold_reason}" ]]; then' \
                'if [[ -x "${_relabel_helper}" && -z "${_activation_hold_reason}" ]]; then'; do
            grep -qxF "${gate}" "${SCRIPT}" \
                && pass "a held audit gates: ${gate:0:72}" \
                || fail "a step that activates a package no longer reads the held state: ${gate}"
        done
    fi
    # The load block, read out of the helper, over fixture libraries that define every function it probes: one that then
    # returns non-zero refuses as a missing one does, beside both returning 0 as the control.
    load_block="$(awk '/^_providers_lib=/{on=1} on{print} on&&/^_providers_loaded=1$/{exit}' "${SCRIPT}")"
    if ! grep -q 'die MSG-D6Q3 ' <<<"${load_block}"; then
        fail "the library load block is no longer where this reads it"
    else
        printf '%s\n' 'ai_tools_providers__list_enabled_agents() { :; }' > "${TESTDIR}/providers-ok.lib.sh"
        printf '%s\n' 'ai_tools_npm_verify__verify_signatures() { :; }' \
            'ai_tools_npm_verify__is_signature_required() { :; }' > "${TESTDIR}/verify-ok.lib.sh"
        { cat "${TESTDIR}/providers-ok.lib.sh"; printf 'return 1\n'; } > "${TESTDIR}/providers-fails.lib.sh"
        { cat "${TESTDIR}/verify-ok.lib.sh"; printf 'return 1\n'; } > "${TESTDIR}/verify-fails.lib.sh"
        # run_load <providers-fixture> <verifier-fixture>: the block with its two paths replaced; prints what it said
        # and `loaded=<_providers_loaded>`.
        run_load() {
            # shellcheck disable=SC2016  # the inner shell expands these, not this one
            bash -c '
                set -euo pipefail
                die() { printf "%s\n" "$1"; exit 1; }
                eval "$1"
                printf "loaded=%s\n" "${_providers_loaded}"
            ' _ "$(sed -e "s|^_providers_lib=.*|_providers_lib=$1|" -e "s|^_verify_lib=.*|_verify_lib=$2|" \
                <<<"${load_block}")" 2>&1 || true
        }
        out="$(run_load "${TESTDIR}/providers-ok.lib.sh" "${TESTDIR}/verify-ok.lib.sh")"
        grep -qx 'loaded=1' <<<"${out}" && ! grep -q 'MSG-D6Q3' <<<"${out}" \
            && pass "control: both libraries load and return 0 -> the run goes on" \
            || fail "control: the load block refused libraries that loaded: $(tr '\n' '|' <<<"${out}")"
        for failing in providers verify; do
            if [[ "${failing}" == providers ]]; then
                out="$(run_load "${TESTDIR}/providers-fails.lib.sh" "${TESTDIR}/verify-ok.lib.sh")"
            else
                out="$(run_load "${TESTDIR}/providers-ok.lib.sh" "${TESTDIR}/verify-fails.lib.sh")"
            fi
            grep -qx 'MSG-D6Q3' <<<"${out}" && ! grep -q '^loaded=' <<<"${out}" \
                && pass "a ${failing} library that defines its functions and returns non-zero refuses under MSG-D6Q3" \
                || fail "a ${failing} library that returned non-zero passed the load: $(tr '\n' '|' <<<"${out}")"
        done
    fi
    # A resolver or verifier library that does not load refuses before the run's first change to the host.
    load_line="$(grep -n -m1 -F 'die MSG-D6Q3 ' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${load_line}" || -z "${useradd_line:-}" ]]; then
        fail "the library refusal or the account creation is no longer where this reads it (refusal -> ${load_line:-none}, account -> ${useradd_line:-none})"
    elif (( load_line < useradd_line )) && ! grep -qE '^[^#]*\[\[ -r "\$\{_verify_lib\}" \]\]' "${SCRIPT}"; then
        pass "a resolver or verifier library that does not load refuses before the run changes the host, and the check is not gated on the library"
    else
        fail "the library refusal (line ${load_line}) does not precede the account creation (${useradd_line}), or the check is still gated on the library being readable"
    fi
fi

# ── _ai_tools_bootstrap__configure_git_identity: the gitconfig's attributes after the identity write ──────────────────
# The write is `git config --file` over /opt/ai-tools/.gitconfig, a readonly path this file cannot redirect,
# so the order is read from the function's text: the control-plane applier follows the last write, and no bare chown
# or chmod is left to restore owner and mode without the label. The applier itself is driven in unit/control-plane.sh.
section "ai-tools-admin system bootstrap: the git identity write restores the gitconfig's label (unit)"
if [[ ! -d "${ROOT}/.git" || ! -r "${SCRIPT}" ]]; then
    skip "the identity write's applier" "not a checkout, so the helper cannot be read from the repository"
elif read_functions identity_body "${SCRIPT}" _ai_tools_bootstrap__configure_git_identity; then
    # The patterns are the function's own text, so the expansions in them are literal (SC2016).
    # shellcheck disable=SC2016
    email_line="$(grep -n -m1 -F 'git config --file "${gc}" user.email' <<<"${identity_body}" | cut -d: -f1)" || true
    # shellcheck disable=SC2016
    restore_line="$(grep -n -m1 -F 'ai_tools_control_plane__restore_file_attributes "root:${SANDBOX_GROUP}" 0644 "${gc}"' \
        <<<"${identity_body}" | cut -d: -f1)" || true
    if [[ -z "${email_line}" || -z "${restore_line}" ]]; then
        fail "the identity write or its applier is no longer where this reads it (write -> ${email_line:-none}, applier -> ${restore_line:-none})"
    elif (( email_line < restore_line )); then
        pass "the applier restores the gitconfig's owner, mode and label after the identity write"
    else
        fail "the applier (${restore_line}) runs before the identity write (${email_line})"
    fi
    if grep -qE '^[[:space:]]*(chown|chmod)[[:space:]].*"\$\{gc\}"' <<<"${identity_body}"; then
        fail "_ai_tools_bootstrap__configure_git_identity still sets the gitconfig's owner or mode itself, apart from the applier"
    else
        pass "_ai_tools_bootstrap__configure_git_identity leaves owner and mode to the applier"
    fi
fi

# ── _ai_tools_bootstrap__configure_git_identity: a gitconfig git cannot read ──────────────────────────────────────────
# Driven over a fixture copy of the function, its library load and its question stubbed: the question answers "adopt",
# the choice that writes, so a step that went on past a failed read would change the fixture. A file without the keys is
# the control that reaches the question.
section "ai-tools-admin system bootstrap: a gitconfig git cannot read ends the identity step (unit)"
if read_functions identity_functions "${HELPER}" _ai_tools_bootstrap__read_git_config_error _ai_tools_bootstrap__configure_git_identity warn log sanitize_message_text; then
    # Root reads a file of any mode, so a run of the suite drives the step as the projects user.
    identity_runner=()
    if (( EUID == 0 )); then identity_runner=(runuser -u "${PROJECTS_USER}" --); fi
    if [[ "$(${identity_runner[@]+"${identity_runner[@]}"} bash -c 'echo "${EUID}"')" == "${PROJECTS_UID}" && "${PROJECTS_UID}" != 0 ]]; then
        pass "control: the identity step is driven as the projects user, uid ${PROJECTS_UID}"
    else
        fail "control: the identity step is not driven as the projects user, so the case of a file git may not open shows nothing"
    fi
    # drive_identity <gitconfig text, or - for no file> [<mode>]: the step over that file, under the C locale, since
    # the cases read git's own line. IDENTITY_OUT holds what it printed, with a line where it asked,
    # and IDENTITY_CHANGED whether the file changed: git writes a new inode.
    drive_identity() {
        local home="${TESTDIR}/identity" before
        rm -rf -- "${TESTDIR}/identity"; mkdir -p "${home}/op"
        [[ "$1" == - ]] || { printf '%b' "$1" > "${home}/.gitconfig"; chmod "${2:-0644}" "${home}/.gitconfig"; }
        printf '[user]\n\tname = Op\n\temail = op@example.org\n' > "${home}/op/.gitconfig"
        chmod 0644 "${home}/op/.gitconfig"
        (( EUID != 0 )) || chown -R "${PROJECTS_USER}:" "${home}"
        before="$(stat -c '%i %a %s' "${home}/.gitconfig" 2>&1)" || true
        # shellcheck disable=SC2016  # expands in the run's own shell
        IDENTITY_OUT="$("${identity_runner[@]}" env LC_ALL=C SUDO_USER=op bash -c 'set -euo pipefail
            eval "$1"; SANDBOX_HOME="$2" SANDBOX_GROUP=ai-tools
            require_msg_lib() { :; }; getent() { printf "op:x:1:1::%s/op:/bin/bash\n" "${SANDBOX_HOME}"; }
            ai_tools_msg__block() { :; }; ai_tools_msg__pick() { echo ASKED >&2; echo 1; }
            ai_tools_control_plane__restore_file_attributes() { :; }
            _ai_tools_bootstrap__configure_git_identity; echo "rc=$?"' _ "${identity_functions}" "${home}" 2>&1)" || IDENTITY_OUT+=" ended $?"
        IDENTITY_CHANGED=yes
        if [[ "$(stat -c '%i %a %s' "${home}/.gitconfig" 2>&1 || true)" == "${before}" ]]; then IDENTITY_CHANGED=no; fi
    }
    drive_identity '[user\nname = x\n'
    assert_msg MSG-Y6J7 "${IDENTITY_OUT}" "a gitconfig git cannot parse is reported under its code"
    if grep -qF "git cannot read ${TESTDIR}/identity/.gitconfig" <<<"${IDENTITY_OUT}" && grep -qF 'bad config line 1' <<<"${IDENTITY_OUT}" \
            && ! grep -qx ASKED <<<"${IDENTITY_OUT}" && [[ "${IDENTITY_CHANGED}" == no ]] && grep -qx 'rc=0' <<<"${IDENTITY_OUT}"; then
        pass "it names the file and git's own line, does not ask, leaves the file as it was, and the run goes on"
    else
        fail "a gitconfig git cannot parse (changed: ${IDENTITY_CHANGED}): ${IDENTITY_OUT}"
    fi
    # A file git may not open: a lookup of one key exits 1 there, as it does for an absent key, so the step reads
    # the file
    # whole.
    drive_identity '[user]\n\tname = Kept\n' 0000
    key_status=0; "${identity_runner[@]}" env LC_ALL=C git config --file "${TESTDIR}/identity/.gitconfig" user.name >/dev/null 2>&1 || key_status=$?
    if grep -qx MSG-Y6J7 <<<"${IDENTITY_OUT}" && grep -qF 'Permission denied' <<<"${IDENTITY_OUT}" && ! grep -qx ASKED <<<"${IDENTITY_OUT}" \
            && [[ "${key_status}" == 1 && "${IDENTITY_CHANGED}" == no ]] && grep -qx 'rc=0' <<<"${IDENTITY_OUT}"; then
        pass "a gitconfig git may not open, where a key lookup exits 1 as for an absent key, is reported the same way and left as it was"
    else
        fail "a gitconfig git may not open (key lookup exit ${key_status}, changed: ${IDENTITY_CHANGED}): ${IDENTITY_OUT}"
    fi
    drive_identity '[safe]\n\tdirectory = /x\n'
    if grep -qx ASKED <<<"${IDENTITY_OUT}" && ! grep -qx MSG-Y6J7 <<<"${IDENTITY_OUT}" && [[ "${IDENTITY_CHANGED}" == yes ]] \
            && [[ "$(git config --file "${TESTDIR}/identity/.gitconfig" user.email)" == op@example.org ]]; then
        pass "control: a gitconfig without the keys reaches the question, and the answer is written"
    else
        fail "a gitconfig without the keys (changed: ${IDENTITY_CHANGED}): ${IDENTITY_OUT}"
    fi
    drive_identity -
    if grep -qF 'not present yet' <<<"${IDENTITY_OUT}" && ! grep -qx ASKED <<<"${IDENTITY_OUT}" && ! grep -qx MSG-Y6J7 <<<"${IDENTITY_OUT}"; then
        pass "control: a host without the gitconfig is told that it is not there yet, and is not asked"
    else
        fail "a host without the gitconfig: ${IDENTITY_OUT}"
    fi
fi

# ── The nvm installer's fetch ────────────────────────────────────────────────────────────────────────────────────────
# The lines are read out of the install step and run in a shell of their own, with curl a function that answers
# as the real one does: a transient failure is retried only where `--retry` asks for it, a failed transfer leaves
# the part that arrived, and `-o` names a file. The installer's text writes one marker on its first line and one on its
# last.
section "ai-tools-admin system bootstrap: the nvm installer runs whole or not at all (unit)"
fetch_step="$(awk 'index($0, "if [ ! -s \"${NVM_DIR}/nvm.sh\" ]; then") == 1 {open=1} open; open && /^fi$/ {exit}' "${SCRIPT}" 2>/dev/null)" || fetch_step=""
if [[ ! -r "${SCRIPT}" ]]; then
    skip "the nvm installer's fetch" "not a checkout, so the install step cannot be read from the repository"
elif [[ "${fetch_step}" != *install.sh* ]]; then
    fail "the install step's fetch is no longer where this reads it"
else
    FETCH_DIR="${TESTDIR}/fetch"
    # drive_fetch <failures before an answer>: the lines over that curl, fed on stdin as the step feeds its shell.
    # FETCH_RAN names the markers the run left, `step-went-on` where the line after the fetch was reached.
    drive_fetch() {
        rm -rf -- "${TESTDIR}/fetch"; mkdir -p "${FETCH_DIR}"
        # shellcheck disable=SC2016  # expands in the run's own shell
        printf '%s\n' 'set -euo pipefail
curl() {
    local retries=0 output=/dev/stdout attempt first=": > \"${FETCH_DIR}/first\"" rest="cat > /dev/null; : > \"${FETCH_DIR}/last\""
    while (( $# )); do case "$1" in --retry) retries="$2"; shift ;; -o) output="$2"; shift ;; esac; shift; done
    for (( attempt = 0; attempt <= retries; attempt++ )); do
        (( attempt < FAILURES )) || { printf "%s\n" "${first}" "${rest}" > "${output}"; return 0; }
        printf "%s\n" "${first}" > "${output}"
    done
    return 22
}' "${fetch_step}" ': > "${FETCH_DIR}/step-went-on"' > "${FETCH_DIR}/step"
        FETCH_STATUS=0
        env FETCH_DIR="${FETCH_DIR}" FAILURES="$1" NVM_DIR="${FETCH_DIR}/nvm" NVM_VERSION=v0.0.0 TMPDIR="${FETCH_DIR}" \
            bash -s < "${FETCH_DIR}/step" > "${FETCH_DIR}/out" 2>&1 || FETCH_STATUS=$?
        FETCH_RAN=""
        for marker in first last step-went-on; do
            if [[ -e "${FETCH_DIR}/${marker}" ]]; then FETCH_RAN+="${marker} "; fi
        done
    }
    drive_fetch 1
    if [[ "${FETCH_STATUS}" == 0 && "${FETCH_RAN}" == "first last step-went-on " ]]; then
        pass "a fetch that fails once and then answers runs the whole installer, and the step goes on"
    else
        fail "a fetch that fails once: exit ${FETCH_STATUS}, ran [${FETCH_RAN}]: $(tr '\n' '|' < "${FETCH_DIR}/out")"
    fi
    if [[ -z "$(find "${FETCH_DIR}" -name 'tmp.*')" ]]; then
        pass "the fetched file is removed when the step ends"
    else
        fail "the fetched file is left behind"
    fi
    drive_fetch 99
    if [[ "${FETCH_STATUS}" != 0 && -z "${FETCH_RAN}" ]]; then
        pass "a fetch that fails throughout ends the step, and no line of the installer runs"
    else
        fail "a fetch that fails throughout: exit ${FETCH_STATUS}, ran [${FETCH_RAN}]"
    fi
fi

# ── report_required_dac_only_state: the notice ahead of a launch that would refuse ────────────────────────────────────
# The step names a host where AI_TOOLS_REQUIRE_SELINUX makes every launch refuse, so it is driven in both directions
# over a stubbed reader (unit/confinement.sh drives the reader): each state prints the notice under its code
# with that state's remedy and the line that declares the host DAC-only, a reader returning 1 prints nothing,
# and neither changes the step's status, since the host is provisioned either way.
section "ai-tools-admin system bootstrap: the DAC-only requirement notice (unit)"
CONFINEMENT_LIB="/usr/local/lib/ai-tools/confinement.lib.sh"
if [[ ! -r "${CONFINEMENT_LIB}" ]]; then
    skip "DAC-only requirement notice" "the step reads ${CONFINEMENT_LIB}, which this host has not deployed"
else
    run_dac_only_notice() {  # run_dac_only_notice <reader-stub>
        AI_TOOLS_OPERATOR_CONF=/etc/ai-tools/operator.conf bash -c '
            set -euo pipefail
            # shellcheck source=/dev/null
            source "$1"
            eval "$3"
            # shellcheck source=/dev/null
            source "$2"
            declare -F report_required_dac_only_state >/dev/null 2>&1 || { printf "NO SUCH FUNCTION\n"; exit 0; }
            rc=0; report_required_dac_only_state || rc=$?
            printf "rc=%s\n" "${rc}"
        ' _ "${CONFINEMENT_LIB}" "${HELPER}" "$1" 2>&1 || true
    }
    out="$(run_dac_only_notice 'ai_tools_confinement__read_required_dac_only_state() { printf "disabled\n"; }')"
    if [[ "${out}" == *"NO SUCH FUNCTION"* ]]; then
        fail "the helper does not define report_required_dac_only_state when sourced"
    else
        assert_msg MSG-F2X6 "${out}" "SELinux disabled under the requirement"
        if grep -qF 'SELinux is disabled' <<<"${out}" && grep -qF 'refuses (MSG-W2G6)' <<<"${out}" \
                && grep -qF 'SELINUX=enforcing in /etc/selinux/config' <<<"${out}" \
                && grep -qF 'AI_TOOLS_REQUIRE_SELINUX=no' <<<"${out}" && grep -qx 'rc=0' <<<"${out}"; then
            pass "SELinux disabled: the notice names the refusal, the enable step and the DAC-only line, at rc 0"
        else
            fail "SELinux disabled notice: $(tr '\n' '|' <<<"${out}")"
        fi
        out="$(run_dac_only_notice 'ai_tools_confinement__read_required_dac_only_state() { printf "module-absent\n"; }')"
        assert_msg MSG-F2X6 "${out}" "the policy not installed under the requirement"
        if grep -qF 'policy is not installed' <<<"${out}" && grep -qF 'sudo dnf install ai-tools-selinux' <<<"${out}" \
                && grep -qF 'selinux/install-selinux.sh install' <<<"${out}" \
                && grep -qF 'AI_TOOLS_REQUIRE_SELINUX=no' <<<"${out}" && grep -qx 'rc=0' <<<"${out}"; then
            pass "the policy not installed: the notice names both installs and the DAC-only line, at rc 0"
        else
            fail "policy not installed notice: $(tr '\n' '|' <<<"${out}")"
        fi
        # A Permissive host without the policy needs both steps, so the notice names the enforce step as well.
        out="$(run_dac_only_notice 'ai_tools_confinement__read_required_dac_only_state() { printf "module-absent\n"; }
            getenforce() { printf "Permissive\n"; }')"
        if grep -qF 'sudo dnf install ai-tools-selinux' <<<"${out}" && grep -qF 'sudo setenforce 1' <<<"${out}"; then
            pass "the policy not installed on a Permissive host: the notice names the install and the enforce step"
        else
            fail "Permissive host without the policy: $(tr '\n' '|' <<<"${out}")"
        fi
        out="$(run_dac_only_notice 'ai_tools_confinement__read_required_dac_only_state() { printf "module-absent\n"; }
            getenforce() { printf "Enforcing\n"; }')"
        if grep -qF 'sudo dnf install ai-tools-selinux' <<<"${out}" && ! grep -qF 'sudo setenforce 1' <<<"${out}"; then
            pass "the policy not installed on an Enforcing host: the notice names the install alone"
        else
            fail "Enforcing host without the policy: $(tr '\n' '|' <<<"${out}")"
        fi
        out="$(run_dac_only_notice 'ai_tools_confinement__read_required_dac_only_state() { return 1; }')"
        if [[ "${out}" == "rc=0" ]]; then
            pass "a reader that names no state prints nothing, at rc 0"
        else
            fail "a reader naming no state still printed: $(tr '\n' '|' <<<"${out}")"
        fi
    fi
fi
# The notice follows the launch-requirements offer, which can write the other switch, and precedes the closing report.
if [[ ! -r "${SCRIPT}" ]]; then
    skip "the DAC-only notice's place" "not a checkout, so the helper cannot be read from the repository"
else
    offer_line="$(grep -n -m1 -x 'offer_launch_requirements' "${SCRIPT}" | cut -d: -f1)" || true
    notice_line="$(grep -n -m1 -x 'report_required_dac_only_state' "${SCRIPT}" | cut -d: -f1)" || true
    shadow_line="$(grep -n -m1 -x 'report_shadowed_operators' "${SCRIPT}" | cut -d: -f1)" || true
    if [[ -z "${offer_line}" || -z "${notice_line}" || -z "${shadow_line}" ]]; then
        fail "a closing step is no longer where this reads it (offer ${offer_line:-none}, notice ${notice_line:-none}, report ${shadow_line:-none})"
    elif (( offer_line < notice_line && notice_line < shadow_line )); then
        pass "the DAC-only notice runs after the launch-requirements offer and before the shadowed-operator report"
    else
        fail "the DAC-only notice (${notice_line}) is out of order (offer ${offer_line}, report ${shadow_line})"
    fi
fi

finish
