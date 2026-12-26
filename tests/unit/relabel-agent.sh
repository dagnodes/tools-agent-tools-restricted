#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/relabel-agent.sh
# Unit test for how ai-tools-relabel-agent closes a run over the labelling library's status lines: what it files
# per agent for ai-tools status, which code it prints, and its exit status. The helper runs as root and labels the host,
# so its closing functions (render_label_report, record_label_outcomes, report_agent_unlabel_outcome) and its emitters
# are read out of it as text (extract_function) and driven in a fresh bash per case, with record_label_outcome stubbed
# to print what would be filed.
#
# The case that carries the file is a config directory that did not take its type: the run files the agent failed
# and exits 1 under the mislabel code, so ai-tools-relabel.service reads failed, beside a run where every path took its
# type as the control. A config directory whose walk left hardlinked files is said and filed as the agent's verdict,
# and the `--remove` form's rendering of each status the library returns is driven through report_agent_unlabel_outcome:
# a package erase completes over a walk that left entries, could not label one, or could not start.
#
# The deployed helper is preferred where this account can read it and it defines the functions, the checkout's
# otherwise; a non-root run reads the checkout, since the deployed helper is 750 root:root.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

section "relabel-agent: closing a run over the library's status lines (unit)"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER="/usr/local/libexec/ai-tools/ai-tools-relabel-agent"
# The deployed helper is current when it defines _ai_tools_relabel_agent__exit_on_verification_failure, the last
# of the closing functions to arrive.
if [[ ! -r "${HELPER}" ]] || ! command grep -q '^_ai_tools_relabel_agent__exit_on_verification_failure() {' "${HELPER}"; then
    HELPER="${ROOT}/src/usr/local/libexec/ai-tools/ai-tools-relabel-agent.sh"
fi
note "the closing functions" "read from ${HELPER}"

mktestdir

# The functions a case runs, in the order the helper defines them; every one must come out of the helper non-empty.
functions=(say warn _ai_tools_relabel_agent__report_error die report_agent_unlabel_outcome
           _ai_tools_relabel_agent__exit_on_verification_failure render_label_report record_label_outcomes)
extracted="${TESTDIR}/closing.sh"
: > "${extracted}"
missing=()
for name in "${functions[@]}"; do
    body="$(extract_function "${HELPER}" "${name}")"
    if [[ -z "${body}" ]]; then missing+=("${name}"); continue; fi
    printf '%s\n' "${body}" >> "${extracted}"
done
if (( ${#missing[@]} )); then
    fail "${HELPER} does not define ${missing[*]}, so the run's close cannot be driven"
    finish; exit
fi
pass "the helper defines each function the cases drive (control)"

# The probe sources the extracted functions with the logger and record writer stubbed, then closes a run over the status
# lines and library status it is given. Both streams are captured by the caller.
probe="${TESTDIR}/probe.sh"
cat > "${probe}" <<'PROBE'
set -euo pipefail
source "$1"
ai_tools_log__info() { :; }; ai_tools_log__warn() { printf 'log %s\n' "$*"; }; ai_tools_log__error() { :; }
record_label_outcome() { printf 'record %s %s %s\n' "$1" "$2" "${3:-}"; }
render_label_report "$2"
record_label_outcomes
PROBE
# Exercise the helper's actual close after its report: the block from `labelling_failed=0` to its last line,
# with the library's status, the count of failed pin steps and whether the verifier loaded supplied by each case.
status_close="$(sed -n '/^labelling_failed=0$/,/^(( labelling_failed == 0 )) || exit 1$/p' "${HELPER}")"
if [[ -z "${status_close}" ]] || ! command grep -qxF '(( labelling_failed == 0 )) || exit 1' <<< "${status_close}"; then
    fail "${HELPER} has no closing block ending on its exit"
    finish; exit
fi
# shellcheck disable=SC2016  # the probe expands these, not this shell
printf 'report="$2"; status="${3:-0}"; _AI_TOOLS_RELABEL_AGENT__FAILED_PIN_COUNT="${4:-0}"; _AI_TOOLS_RELABEL_AGENT__REMEDY_COUNT="${4:-0}"; entrypoint_verify_loaded="${5-yes}"\nENTRYPOINT_VERIFY_LIB=/fixture/entrypoint-verify.lib.sh\n%s\n' \
    "${status_close}" >> "${probe}"

# close_run <status-lines> [library-status] [failed-pin-steps] [verifier-loaded] : sets OUT (both streams) and RC.
close_run() {
    RC=0; OUT="$(bash "${probe}" "${extracted}" "$1" "${2:-0}" "${3:-0}" "${4-yes}" 2>&1)" || RC=$?
}
# find_last_message_code : print the last message code in OUT.
find_last_message_code() { command grep -xE 'MSG-[A-Z][0-9][A-Z][0-9]' <<< "${OUT}" | tail -n 1; }
has_line() {
    if command grep -qxF -- "$2" <<< "${OUT}"; then pass "$1"; else fail "$1: '$2' absent: ${OUT//$'\n'/ | }"; fi
}

# ── A config directory that did not take its type ────────────────────────────────────────────
section "a path that did not take its type fails the run, and every path labelled is the control"
close_run $'ok /opt/ai-tools/.acme\nagent acme ok'
has_line "control: the agent is filed ok" "record acme ok "
if [[ "${RC}" -eq 0 ]]; then pass "control: the run exits 0"; else fail "control: the run exits ${RC}"; fi
close_run $'bad /opt/ai-tools/.acme usr_t ai_tools_home_t\nagent acme failed' 1
has_line "the agent is filed failed with the reason a mislabel takes" "record acme failed did-not-take-its-type"
assert_msg MSG-G7C7 "${OUT}" "the run names the path and the type it carries"
if command grep -qF "wrong type on /opt/ai-tools/.acme: it is 'usr_t', NOT ai_tools_home_t" <<< "${OUT}"; then
    pass "the warning names the path, its type and the type it wanted"
else
    fail "the warning does not name the path and both types: ${OUT//$'\n'/ | }"
fi
assert_msg MSG-N9B9 "${OUT}" "the run fails over the mislabelled path"
if [[ "${RC}" -eq 1 ]]; then pass "the run exits 1"; else fail "the run exits ${RC} over a mislabelled path"; fi

# ── A failed pin step does not stop the labelling ────────────────────────────────────────────
# The pin loop's failures close the run under MSG-W6V4 as its last coded line, after the labelling filed every agent;
# a labelling failure beside one prints its own code first. A verifier that did not load closes under MSG-H9M5.
section "a failed pin step closes the run after the labelling, as its last line"
close_run $'ok /opt/ai-tools/.acme\nagent acme ok' 0 1
has_line "the agent the labelling reached is filed ok" "record acme ok "
assert_msg MSG-W6V4 "${OUT}" "the run names the toolchain as tampered"
if [[ "${RC}" -eq 1 && "$(find_last_message_code)" == MSG-W6V4 ]]; then
    pass "a failed pin step exits 1 with MSG-W6V4 as the last coded line"
else
    fail "a failed pin step exits ${RC} with the last code '$(find_last_message_code)': ${OUT//$'\n'/ | }"
fi
close_run $'bad /opt/ai-tools/.acme usr_t ai_tools_home_t\nagent acme failed' 1 1
assert_msg MSG-N9B9 "${OUT}" "the labelling's failure is named beside the pin failure"
if [[ "${RC}" -eq 1 && "$(find_last_message_code)" == MSG-W6V4 ]]; then
    pass "where both halves failed, the labelling's code prints and MSG-W6V4 is last"
else
    fail "both halves failed: exit ${RC}, last code '$(find_last_message_code)': ${OUT//$'\n'/ | }"
fi
close_run $'ok /opt/ai-tools/.acme\nagent acme ok' 0 0 ""
if [[ "${RC}" -eq 1 && "$(find_last_message_code)" == MSG-H9M5 ]] && command grep -qF 'reinstall ai-tools-base' <<< "${OUT}"; then
    pass "a verifier that did not load closes the run under MSG-H9M5, naming the reinstall"
else
    fail "a verifier that did not load: exit ${RC}, last code '$(find_last_message_code)': ${OUT//$'\n'/ | }"
fi
close_run $'ok /opt/ai-tools/.acme\nagent acme ok' 0 0
if [[ "${RC}" -eq 0 ]] && [[ -z "$(find_last_message_code)" ]]; then
    pass "control: no failed pin step and the verifier loaded closes at 0 with no code"
else
    fail "control: exit ${RC}, last code '$(find_last_message_code)'"
fi
# The DAC-only branch returns before the closing block, so its order is read as source: the end of a pin failure
# precedes its exit 0, and the labelling runs ahead of the first end call.
dac_branch="$(sed -n '/^if (( status == 2 )); then$/,/^fi$/p' "${HELPER}")"
end_line="$(command grep -n '_ai_tools_relabel_agent__exit_on_verification_failure$' <<< "${dac_branch}" | cut -d: -f1 | awk 'NR == 1' || true)"
exit_line="$(command grep -n '^    exit 0$' <<< "${dac_branch}" | cut -d: -f1 | awk 'NR == 1' || true)"
if [[ -n "${end_line}" && -n "${exit_line}" ]] && (( end_line < exit_line )); then
    pass "the branch without the SELinux layer ends on a failed pin step before its exit 0"
else
    fail "the branch without the SELinux layer does not end on a failed pin step before its exit 0"
fi
label_line="$(command grep -n '^report="\$(ai_tools_relabel__label_agent_paths)"' "${HELPER}" | cut -d: -f1 | awk 'NR == 1' || true)"
first_end="$(command grep -n '^ *_ai_tools_relabel_agent__exit_on_verification_failure$' "${HELPER}" | cut -d: -f1 | awk 'NR == 1' || true)"
if [[ -n "${label_line}" && -n "${first_end}" ]] && (( label_line < first_end )) \
        && ! command grep -q '^(( _AI_TOOLS_RELABEL_AGENT__FAILED_PIN_COUNT == 0 ))' "${HELPER}"; then
    pass "the labelling runs ahead of the first end call, and no top-level pin check precedes it"
else
    fail "the labelling (line ${label_line:-?}) does not precede the first end call (line ${first_end:-?})"
fi

# ── The remedy for a changed binary ──────────────────────────────────────────────────────────
# Where the package directory is derived, the remedy removes it as the sandbox account and reprovisions; where it
# is not, the remedy is the provisioning command alone, as the launch's refusal names it. The package-directory reader
# is stubbed both ways, and once to a directory holding a space, which the line quotes for a shell. The checkout's
# helper carries the account as the token install.sh substitutes, so the probe takes the same substitution.
section "the remedy names the provisioning command alone where no package directory is derived"
remedy_probe="${TESTDIR}/remedy.sh"
if read_functions remedy_text "${HELPER}" say reinstall_remedy _ai_tools_relabel_agent__print_reinstall_remedy; then
    printf '%s\n' "${remedy_text//@SANDBOX_USER@/${SANDBOX_USER}}" > "${remedy_probe}"
    # shellcheck disable=SC2016  # the probe expands these, not this shell
    printf '%s\n' 'ai_tools_providers__read_agent_manifest_field() { printf "@acme/cli"; }' \
        'ai_tools_entrypoint_verify__find_package_dir() { case "${1:-}" in /fixture/pkg/*) printf /fixture/pkg ;; "/fixture/a b/"*) printf "/fixture/a b" ;; esac; return 0; }' \
        '_ai_tools_relabel_agent__print_reinstall_remedy acme "$1"' >> "${remedy_probe}"
    OUT="$(bash "${remedy_probe}" /fixture/pkg/bin/acme 2>&1)" || true
    if command grep -qxF "  sudo -u ${SANDBOX_USER} rm -rf -- /fixture/pkg" <<< "${OUT}" \
            && ! command grep -qF 'sudo rm' <<< "${OUT}" && command grep -qF 'atr admin system bootstrap' <<< "${OUT}"; then
        pass "control: a derived package directory is removed as ${SANDBOX_USER} ahead of the provisioning command, and not by root"
    else
        fail "control: the remedy over a package directory: ${OUT//$'\n'/ | }"
    fi
    OUT="$(bash "${remedy_probe}" '/fixture/a b/bin/acme' 2>&1)" || true
    if command grep -qxF "  sudo -u ${SANDBOX_USER} rm -rf -- /fixture/a\\ b" <<< "${OUT}"; then
        pass "the removal quotes the directory for a shell, so a space does not split it into two paths"
    else
        fail "the removal of a directory holding a space: ${OUT//$'\n'/ | }"
    fi
    OUT="$(bash "${remedy_probe}" /fixture/elsewhere/acme 2>&1)" || true
    if command grep -qxF '  atr admin system bootstrap' <<< "${OUT}" \
            && command grep -qF "acme: the entrypoint's package directory could not be determined safely" <<< "${OUT}" \
            && ! command grep -qF 'rm -rf' <<< "${OUT}"; then
        pass "without a package directory the remedy is the provisioning command alone, saying the directory was not determined"
    else
        fail "the remedy without a package directory: ${OUT//$'\n'/ | }"
    fi
fi

# ── What the close says of a failed pin step ─────────────────────────────────────────────────
# Two failures of different meaning end on one line: a changed binary, whose launch refuses at its pin, and a signature
# that did not verify over a binary that still matches its pin, which launches. The pin step itself is run for each,
# from the helper's text with the library's own verdict functions, and with the readers and the verifier stubbed. Its
# stderr alone is read, which is what an agent package's scriptlet leaves on the terminal: the close is held to its
# whole text -- the count, the warning and the pointer -- and the lines it points at have to be there, each agent named
# with every command of its remedy.
section "the close of a failed pin step gives the count and points at each agent's lines"
pin_script_path="${TESTDIR}/pin-step.sh"
if read_functions pin_functions "${HELPER}" say warn _ai_tools_relabel_agent__report_error die reinstall_remedy \
        _ai_tools_relabel_agent__record_stale_mark report_entrypoint_refusal \
        _ai_tools_relabel_agent__print_reinstall_remedy _ai_tools_relabel_agent__report_changed_under_same_version \
        _ai_tools_relabel_agent__record_unverified_release_stale_mark \
        observe_agent_entrypoint pin_agent_entrypoint _installed_agent_version \
        _ai_tools_relabel_agent__exit_on_verification_failure \
        && read_functions verdict_functions "${ROOT}/src/usr/local/lib/ai-tools/entrypoint-verify.lib.sh" \
        ai_tools_entrypoint_verify__evaluate_observed_pin \
        ai_tools_entrypoint_verify__evaluate_unverified_release_stale_mark; then
    # Each agent's name selects its tier and its outcome: `changed` does not declare a release manifest and hashes
    # otherwise than its pin; `unsigned` declares one whose signature does not verify, over a binary that matches its
    # pin; `offline` declares one that could not be fetched, over a binary that matches its pin, and `offline-changed`
    # over one that does not. `changed-bare` is a launcher outside every package, as a copy that followed npm's link
    # leaves one: it has neither a version nor a package directory, so its pin holds the version `unknown` and its
    # remedy is the provisioning command alone.
    # shellcheck disable=SC2016  # the probe expands these, not this shell
    pin_stubs='ai_tools_log__info() { :; }; ai_tools_log__warn() { :; }; ai_tools_log__error() { :; }
        pinned_digest="$(printf "%064d" 1)"; changed_digest="$(printf "%064d" 2)"
        ai_tools_providers__read_agent_manifest_field() {
            case "$1:$2" in unsigned*:release_manifest_url|offline*:release_manifest_url) printf "https://vendor.example/{version}" ;;
                *:npm_package) printf "@acme/cli" ;; esac; }
        ai_tools_relabel__resolve_agent_entrypoint_path() { printf "/fixture/%s/bin/acme" "$1"; }
        ai_tools_entrypoint_verify__find_package_dir() { case "$1" in *-bare/*) return 1 ;; esac; printf "%s" "${1%/bin/acme}"; }
        ai_tools_entrypoint_verify__read_installed_version() { case "$1" in *-bare/*) return 1 ;; esac; printf 1.2.3; }
        ai_tools_entrypoint_verify__calculate_sha256() {
            case "$1" in /fixture/changed*|/fixture/offline-changed*) printf "%s" "${changed_digest}" ;; *) printf "%s" "${pinned_digest}" ;; esac; }
        ai_tools_entrypoint_verify__calculate_inputs_digest() { printf inputs; }
        ai_tools_entrypoint_verify__read_pin_version() { case "$1" in *-bare) printf unknown ;; *) printf 1.2.3 ;; esac; }
        ai_tools_entrypoint_verify__read_pin() { printf "%s" "${pinned_digest}"; }
        ai_tools_entrypoint_verify__read_stale_field() { return 1; }
        ai_tools_entrypoint_verify__write_stale() { :; }
        ai_tools_entrypoint_verify__clear_stale() { :; }
        ai_tools_entrypoint_verify__verify_release() {
            case "$1" in /fixture/offline*) printf "the release manifest could not be fetched\n" >&2; return 2 ;; esac
            printf "the signature did not verify\n" >&2; return 1; }'
    # shellcheck disable=SC2016  # the probe expands these, not this shell
    printf '%s\n' 'set -uo pipefail' "${pin_functions//@SANDBOX_USER@/${SANDBOX_USER}}" "${verdict_functions}" "${pin_stubs}" \
        'entrypoint_verify_loaded=yes; ENTRYPOINT_VERIFY_LIB=/fixture/entrypoint-verify.lib.sh; _AI_TOOLS_RELABEL_AGENT__FAILED_PIN_COUNT=0; _AI_TOOLS_RELABEL_AGENT__REMEDY_COUNT=0' \
        'for agent in "$@"; do pin_agent_entrypoint "${agent}" || _AI_TOOLS_RELABEL_AGENT__FAILED_PIN_COUNT=$(( _AI_TOOLS_RELABEL_AGENT__FAILED_PIN_COUNT + 1 )); done' \
        '_ai_tools_relabel_agent__exit_on_verification_failure' > "${pin_script_path}"
    # The installed bytes against the pin, read through the same stubs ahead of the runs that depend on them.
    # shellcheck disable=SC2016  # the fresh shell expands these
    pin_matches="$(bash -c 'eval "$1"; shift
        for agent in "$@"; do
            [[ "$(ai_tools_entrypoint_verify__calculate_sha256 "/fixture/${agent}/bin/acme")" == "$(ai_tools_entrypoint_verify__read_pin "${agent}")" ]] \
                && printf "%s matches\n" "${agent}" || printf "%s differs\n" "${agent}"
        done' _ "${pin_stubs}" changed changed-bare offline-changed unsigned offline)"
    if [[ "${pin_matches}" == $'changed differs\nchanged-bare differs\noffline-changed differs\nunsigned matches\noffline matches' ]]; then
        pass "control: each changed binary differs from its pin, and each other one matches it"
    else
        fail "control: the fixtures against their pins: ${pin_matches//$'\n'/ | }"
    fi
    # assert_verification_failure_summary <description> <failure-count> <agent>... : run the pin step for the agents
    # and hold the last line of its stderr to the close. Sets OUT to that stderr, and RC.
    assert_verification_failure_summary() {
        local description="$1" expected_failure_count="$2" expected_summary; shift 2
        RC=0; OUT="$(bash "${pin_script_path}" "$@" 2>&1 >/dev/null)" || RC=$?
        expected_summary="Verification failed for ${expected_failure_count} agent entrypoint$( (( expected_failure_count == 1 )) || printf s ). Treat the toolchain as tampered until you have investigated each failure. Review the findings and recovery commands printed for each affected agent."
        if [[ "${RC}" -eq 1 && "$(find_last_message_code)" == MSG-W6V4 && "$(tail -n 1 <<< "${OUT}")" == *": ${expected_summary}" ]]; then
            pass "${description}"
        else
            fail "${description}: exit ${RC}, last code '$(find_last_message_code)', last line '$(tail -n 1 <<< "${OUT}")'"
        fi
    }
    assert_verification_failure_summary "a changed binary closes on the count, the warning and the pointer" 1 changed
    assert_msg MSG-U6H8 "${OUT}" "control: that run found a binary changed under its version"
    has_line "its remedy names the agent" "ai-tools-relabel-agent: changed: replace the binary, then reprovision the toolchain"
    has_line "and says why the replacement comes first" "Reprovisioning alone does not reinstall an unchanged version."
    has_line "and prints the stop" "  atr stop"
    has_line "and prints the removal of the package" "  sudo -u ${SANDBOX_USER} rm -rf -- /fixture/changed"
    has_line "and prints the provisioning command" "  atr admin system bootstrap"
    assert_verification_failure_summary "a signature that did not verify over a matching binary closes on the same line" 1 unsigned
    has_line "control: that run failed on the signature" "the signature did not verify"
    has_line "its remedy names the agent" "ai-tools-relabel-agent: unsigned: replace the binary, then reprovision the toolchain"
    assert_verification_failure_summary "a changed launcher outside every package closes on the same line" 1 changed-bare
    has_line "its remedy names the agent and that no package directory was determined" \
        "ai-tools-relabel-agent: changed-bare: the entrypoint's package directory could not be determined safely -- reprovision the toolchain:"
    has_line "and prints the provisioning command" "  atr admin system bootstrap"
    if command grep -qF 'rm -rf' <<< "${OUT}"; then
        fail "control: a remedy without a package directory prints a removal: ${OUT//$'\n'/ | }"
    else
        pass "control: that remedy is the one command"
    fi
    assert_verification_failure_summary "a run over several agents counts each failure once" 2 changed unsigned
    has_line "each failed agent is named, the changed one" "ai-tools-relabel-agent: changed: replace the binary, then reprovision the toolchain"
    has_line "each failed agent is named, the unverified one" "ai-tools-relabel-agent: unsigned: replace the binary, then reprovision the toolchain"
    # A release that could not be fetched does not fail the pin step. Over a matching binary no recovery command is
    # printed, so the count leaves the agent out; over a changed one they are, so the count holds it beside a failed
    # step, and alone the run ends at 0 without the close (updater.rule.md, ref-section-b3k5).
    assert_verification_failure_summary "an unfetched release over a matching binary is reported and not counted" 1 changed offline
    assert_msg MSG-B6H9 "${OUT}" "control: that run could not verify the other agent's release"
    assert_verification_failure_summary "a binary changed over an unfetched release is counted beside a failed step" 2 changed offline-changed
    has_line "its remedy names the agent" "ai-tools-relabel-agent: offline-changed: replace the binary, then reprovision the toolchain"
    RC=0; OUT="$(bash "${pin_script_path}" offline-changed 2>&1 >/dev/null)" || RC=$?
    assert_msg MSG-U6H8 "${OUT}" "a binary changed over an unfetched release is reported alone"
    if [[ "${RC}" -eq 0 ]] && ! command grep -qxF MSG-W6V4 <<< "${OUT}"; then
        pass "and alone it ends the run at 0 without the close"
    else
        fail "a binary changed over an unfetched release alone: exit ${RC}: ${OUT//$'\n'/ | }"
    fi
fi

# ── A config directory whose walk left hardlinked files ──────────────────────────────────────
section "a walk that left hardlinked files is said, and the agent is filed by its verdict"
close_run $'ok /opt/ai-tools/.acme
partial acme 2
agent acme ok'
has_line "the left files are said with their count" "ai-tools-relabel-agent: acme: 2 hardlinked path(s) in its config directory kept their current type"
has_line "the agent is filed as its verdict reads" "record acme ok "
if [[ "${RC}" -eq 0 ]]; then pass "the run exits 0"; else fail "the run exits ${RC} over a walk that left hardlinked files"; fi

# ── A config directory the walker could not reach ────────────────────────────────────────────
# The library's skip line for it reads `skip <agent> could not walk its config directory -- <why>`; the run files
# a reason of its own, apart from a rule that did not register, whose skip line is the control.
section "a walk that could not start is filed apart from a rule that did not register"
close_run $'skip acme could not walk its config directory -- libselinux.so.1 did not load\nagent acme failed'
has_line "the agent is filed failed as walker-unavailable" "record acme failed walker-unavailable"
close_run $'skip acme no entrypoint_fcontext declared\nagent acme failed'
has_line "control: a refused declaration is filed as rule-not-registered" "record acme failed rule-not-registered"
close_run $'ok /fixture/bin/acme\nskip acme could not read what the file-context database maps its entrypoint /fixture/bin/acme to -- the launch preflight reads that mapping and refuses without it\nagent acme failed'
has_line "a launcher mapping that could not be read is filed under a reason of its own" "record acme failed entrypoint-mapping-unread"
close_run $'ok /fixture/bin/acme\nskip acme could not finish reading the files its entrypoint rules match under /fixture -- the walk did not complete, and a file may be left unlabelled\nagent acme failed'
has_line "a discovery walk that did not complete is filed under a reason of its own" "record acme failed entrypoint-walk-incomplete"

# ── A name of an entrypoint no declared rule covers ──────────────────────────────────────────
# The entrypoint carries its type, so the run exits 0; the finding is warned about under its code and the agent is filed
# ok with the reason `atr status` counts. The first finding an agent has is the reason its record carries.
section "a name of an entrypoint no declared rule covers is warned about and filed ok with its reason"
close_run $'ok /fixture/bin/acme\nunmapped acme /fixture/bin/acme-third\nagent acme ok'
assert_msg MSG-N4T2 "${OUT}" "an unmapped name is warned about under its code"
has_line "the agent is filed ok with the unmapped reason" "record acme ok unmapped-entrypoint-name"
if command grep -qF 'unmapped name for acme: /fixture/bin/acme-third' <<< "${OUT}"; then
    pass "the warning names the agent and the name"
else
    fail "the warning does not name the agent and the name: ${OUT//$'\n'/ | }"
fi
if [[ "${RC}" -eq 0 ]]; then pass "the run exits 0 over an unmapped name"; else fail "the run exits ${RC} over an unmapped name"; fi
close_run $'ok /fixture/bin/acme\noutside acme /fixture/bin/acme 2\nagent acme ok'
assert_msg MSG-P5G9 "${OUT}" "a name outside the toolchain is warned about under its code"
has_line "the agent is filed ok with the outside reason" "record acme ok entrypoint-name-outside-toolchain"
if command grep -qF 'its entrypoint /fixture/bin/acme has 2 name(s) outside the sandbox toolchain' <<< "${OUT}"; then
    pass "the warning carries the entrypoint and the count"
else
    fail "the warning does not carry the entrypoint and the count: ${OUT//$'\n'/ | }"
fi
close_run $'ok /fixture/bin/acme\nunchecked acme /fixture/bin/acme 2\nagent acme ok'
assert_msg MSG-D9H5 "${OUT}" "names a status line does not print are warned about under their code"
has_line "the agent is filed ok with the unchecked reason" "record acme ok entrypoint-name-unchecked"
if command grep -qF '2 name(s) of its entrypoint /fixture/bin/acme carry a character' <<< "${OUT}" \
        && command grep -qF 'was not read' <<< "${OUT}" && ! command grep -qF 'maps to another type' <<< "${OUT}"; then
    pass "the warning says the mapping was not read, and does not say it maps to another type"
else
    fail "the unchecked warning misstates what was read: ${OUT//$'\n'/ | }"
fi
close_run $'ok /fixture/bin/acme\nunread acme /fixture/bin/acme\nagent acme ok'
assert_msg MSG-T7K7 "${OUT}" "names that could not be read are warned about under their code"
has_line "the agent is filed ok with the unread reason" "record acme ok entrypoint-names-unread"
close_run $'ok /fixture/bin/acme\nunmapped acme /fixture/bin/acme-third\noutside acme /fixture/bin/acme 1\nagent acme ok'
has_line "the first finding is the reason the record carries" "record acme ok unmapped-entrypoint-name"
# The launcher's own path mapped to another type is not a names finding: the launch preflight refuses on it,
# so the library fails the agent and the record carries the reason.
close_run $'ok /fixture/bin/acme\nmismapped acme /fixture/bin/acme\nagent acme failed' 1
assert_msg MSG-R2W5 "${OUT}" "a launcher path mapped to another type is warned about under its code"
has_line "the agent is filed failed with the mapping reason" "record acme failed entrypoint-mapping-overridden"
has_line "the log names the agent, path and mapping failure" "log acme: the file-context database maps its entrypoint /fixture/bin/acme to another type"
assert_msg MSG-N9B9 "${OUT}" "a failed labelling closes with the general error"
if [[ "${RC}" -eq 1 ]]; then pass "the mapping failure exits 1"; else fail "the mapping failure exits ${RC}"; fi
if command grep -qF 'its next session refuses to start' <<< "${OUT}"; then
    pass "the warning says the next session is refused"
else
    fail "the warning does not say the next session is refused: ${OUT//$'\n'/ | }"
fi
# A names finding beside a failure: the failure's reason is the record's, and the names reason is not written over it.
close_run $'bad /fixture/bin/acme lib_t ai_tools_exec_t\nunmapped acme /fixture/bin/acme-third\nagent acme failed' 1
has_line "a failed agent keeps the failure's reason" "record acme failed did-not-take-its-type"
# A wrong live type beside a wrong mapping keeps both details and closes with the same general failure.
close_run $'bad /fixture/bin/acme lib_t ai_tools_exec_t\nmismapped acme /fixture/bin/acme\nagent acme failed' 1
assert_msg MSG-G7C7 "${OUT}" "a wrong live type is reported beside a wrong mapping"
assert_msg MSG-R2W5 "${OUT}" "a wrong mapping is reported beside a wrong live type"
assert_msg MSG-N9B9 "${OUT}" "both failures close with the general error"
if [[ "${RC}" -eq 1 ]]; then pass "both failures exit 1"; else fail "both failures exit ${RC}"; fi

# ── `--remove`: each status ai_tools_relabel__unlabel_agent_paths returns ────────────────────
section "--remove renders each status of the agent unlabel, and an erase completes over a walk left"
unlabel_probe="${TESTDIR}/unlabel-probe.sh"
cat > "${unlabel_probe}" <<'PROBE'
set -euo pipefail
source "$1"
ai_tools_log__info() { :; }; ai_tools_log__warn() { :; }; ai_tools_log__error() { :; }
ai_tools_providers__read_agent_manifest_field() { [[ "$2" == config_dir ]] && printf '.acme\n'; }
CP_HOME=/opt/ai-tools
AI_TOOLS_RELABEL__TREE_DIAGNOSTICS="$3"
report_agent_unlabel_outcome acme "$2"
PROBE
# unlabel_run <status> [diagnostics] : sets OUT (both streams) and RC.
unlabel_run() {
    RC=0; OUT="$(bash "${unlabel_probe}" "${extracted}" "$1" "${2:-}" 2>&1)" || RC=$?
}
unlabel_run 0
has_line "control: status 0 reports the rules dropped" "ai-tools-relabel-agent: dropped the file-context rules for acme"
if [[ "${RC}" -eq 0 ]]; then pass "control: status 0 exits 0"; else fail "control: status 0 exits ${RC}"; fi
unlabel_run 4 "skipped hardlinked path /opt/ai-tools/.acme/x (link count 2)"
assert_msg MSG-R5M2 "${OUT}" "status 4 warns that the config directory's walk left entries"
if command grep -qF 'skipped hardlinked path /opt/ai-tools/.acme/x (link count 2)' <<< "${OUT}"; then
    pass "status 4 carries the walker's diagnostics"
else
    fail "status 4 does not carry the walker's diagnostics: ${OUT//$'\n'/ | }"
fi
if [[ "${RC}" -eq 0 ]]; then pass "status 4 exits 0, so the erase completes"; else fail "status 4 exits ${RC}"; fi
unlabel_run 6 "ai-tools-relabel-tree: libselinux.so.1 does not load"
assert_msg MSG-M5X4 "${OUT}" "status 6 warns that the walk could not start"
if command grep -qF 'libselinux.so.1 does not load' <<< "${OUT}" && command grep -qF 'ai-tools-relabel-tree -- /opt/ai-tools/.acme' <<< "${OUT}"; then
    pass "status 6 carries the walker's reason and names the walk to run over the config directory"
else
    fail "status 6 does not carry the walker's reason and the walk: ${OUT//$'\n'/ | }"
fi
if [[ "${RC}" -eq 0 ]]; then pass "status 6 exits 0, so the erase completes"; else fail "status 6 exits ${RC}"; fi
unlabel_run 1
assert_msg MSG-S6C5 "${OUT}" "status 1 refuses: no usable rule"
if [[ "${RC}" -eq 1 ]]; then pass "status 1 exits 1"; else fail "status 1 exits ${RC}"; fi
unlabel_run 1 "failed to restore the file context of /opt/ai-tools/.acme/x: Permission denied; 1 entries not labelled"
assert_msg MSG-S6C5 "${OUT}" "status 1 refuses as no usable rule whatever the diagnostics hold"
unlabel_run 5 "failed to restore the file context of /opt/ai-tools/.acme/x: Permission denied; 1 entries not labelled"
assert_msg MSG-V4H3 "${OUT}" "status 5 warns that a path the dropped rules covered keeps its type"
if command grep -qF 'ai-tools-relabel-tree -- /opt/ai-tools/.acme' <<< "${OUT}"; then
    pass "status 5 names the config directory's walk as the remedy for an entry it left"
else
    fail "status 5 does not name the config directory's walk: ${OUT//$'\n'/ | }"
fi
# The same status from the entrypoint half: the diagnostic names the path left at its type.
unlabel_run 5 "/opt/ai-tools/.nvm/versions/node/v22.0.0/lib/node_modules/@acme/cli/bin/claude.exe keeps ai_tools_exec_t after its revert"
assert_msg MSG-V4H3 "${OUT}" "status 5 from an entrypoint left at its type warns under the same code"
if command grep -qF 'bin/claude.exe keeps ai_tools_exec_t after its revert' <<< "${OUT}"; then
    pass "status 5 carries the entrypoint path the revert left"
else
    fail "status 5 does not carry the entrypoint path: ${OUT//$'\n'/ | }"
fi
if command grep -qxF MSG-S6C5 <<< "${OUT}"; then
    fail "status 5 is reported as no usable rule"
else
    pass "status 5 is not reported as no usable rule"
fi
if [[ "${RC}" -eq 0 ]]; then pass "status 5 exits 0, so the erase completes"; else fail "status 5 exits ${RC}"; fi
unlabel_run 5 "the walker exited 137 without a diagnostic"
assert_msg MSG-V4H3 "${OUT}" "status 5 from a walker that printed nothing still warns that the walk failed"

finish
