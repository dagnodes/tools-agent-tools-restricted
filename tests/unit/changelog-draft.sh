#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/changelog-draft.sh
# Unit test for `packaging/changelog-draft.sh --check`, the lint over the newest %changelog block of the spec. RPM
# expands macros in that text, so an entry naming `%post` or a macro of the spec prints something else than it says,
# and the page a user reads is the first place it shows. Each unescaped percent of the newest block, continuation lines
# included, is reported with its line and its escaped form, and none of a released block, which is not edited. The lint
# reports and exits 0 either way. Runs a TESTDIR copy of the script beside a fixture spec; does not need root.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../packaging" && pwd)/changelog-draft.sh"
readonly SRC
section "changelog-draft --check: an unescaped percent in the newest block (unit)"

if [[ ! -r "${SRC}" ]]; then
    skip "changelog-draft" "script not readable at ${SRC}"; finish; exit
fi
mktestdir
cp "${SRC}" "${TESTDIR}/changelog-draft.sh"

# write_changelog <newest block line>...: a spec whose newest block holds one entry line per argument, over a released
# block that carries unescaped percents of its own. The newest block's first entry line is line 4.
write_changelog() {
    {
        printf 'Name: ai-tools\n%%changelog\n* Wed Dec 23 2026 dagnodes <tools@dagnodes.org> - 0.2.0-1\n'
        printf '%s\n' "$@"
        printf '\n* Thu Jul 16 2026 dagnodes <tools@dagnodes.org> - 0.1.0-1\n- FIX: the released %%post and %%{old_macro}.\n'
    } > "${TESTDIR}/ai-tools.spec"
}
# run_check [--all]: run the lint through bash, since /tmp may be noexec; its report in out, its exit in status.
run_check() { status=0; out="$(bash "${TESTDIR}/changelog-draft.sh" --check "$@" 2>&1)" || status=$?; }

write_changelog '- FIX: the %post of one package.' '  A continuation line names %{ai_bindir} and %?dist.' \
    '- NEW: an escaped %%post, a 100% figure, 5%, and %%%preun after an escaped one.'
run_check
expected='  line 4: %post is expanded as a macro, write %%post: - FIX: the %post of one package.
  line 5: %{ai_bindir} is expanded as a macro, write %%{ai_bindir}:   A continuation line names %{ai_bindir} and %?dist.
  line 5: %?dist is expanded as a macro, write %%?dist:   A continuation line names %{ai_bindir} and %?dist.
  line 6: %preun is expanded as a macro, write %%preun: - NEW: an escaped %%post, a 100% figure, 5%, and %%%preun after an escap...'
if [[ "$(grep 'is expanded as a macro' <<< "${out}")" == "${expected}" ]]; then
    pass "each unescaped percent of the newest block is reported with its line and its escaped form, a continuation line's too"
else
    fail "the report: ${out}"
fi
if [[ "$(tail -n 1 <<< "${out}")" == *"0.2.0-1"*"2 entries, 0 uncategorized, 0 over 5 lines, 4 unescaped %" && "${status}" == 0 ]]; then
    pass "the summary line counts them, and the lint still exits 0"
else
    fail "the summary (exit ${status}): $(tail -n 1 <<< "${out}")"
fi
run_check --all
if [[ "$(grep -c 'is expanded as a macro' <<< "${out}")" == 4 && "${out}" != *old_macro* \
        && "$(grep '0.1.0-1' <<< "${out}")" != *unescaped* && "${status}" == 0 ]]; then
    pass "under --all a released block is counted without its percents, which are not reported"
else
    fail "under --all (exit ${status}): ${out}"
fi

write_changelog '- FIX: a value read through %(hostname -f) at build time.'
run_check
if [[ "${out}" == *'line 4: %(hostname -f) is expanded as a macro, write %%(hostname -f):'*", 1 unescaped %" ]]; then
    pass "a percent ahead of a parenthesis, whose command RPM runs while it parses the spec, is reported"
else
    fail "a command form: ${out}"
fi

write_changelog '- FIX: the %%post of one package.' '  A continuation line names %%{ai_bindir} at 100% of the hosts.'
run_check
if [[ "${out}" != *"is expanded as a macro"* && "${out}" == *", 0 unescaped %" && "${status}" == 0 ]]; then
    pass "a block that escapes each one is not reported (control)"
else
    fail "an escaped block (exit ${status}): ${out}"
fi

# RPM is what the lint speaks for, so the fixture's two forms are read through it where the host has it: the bare name
# of a macro prints the macro's value, and the escaped form prints the name.
if command -v rpmspec >/dev/null 2>&1; then
    expanded="$(rpmspec --define 'ai_bindir /usr/local/bin' --eval 'names %{ai_bindir}, escaped %%{ai_bindir}' 2>/dev/null || true)"
    if [[ "${expanded}" == 'names /usr/local/bin, escaped %{ai_bindir}' ]]; then
        pass "RPM prints a macro's value for the bare name and the name for the escaped one"
    else
        fail "RPM's own expansion: '${expanded}'"
    fi
else
    note "RPM's expansion" "rpmspec is absent on this host; the two forms were not read through it"
fi

finish
