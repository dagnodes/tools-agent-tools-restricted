#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/lib/prose-findings.sh
# The one reading of the pinned prose checker that the width gate (unit/prose-width.sh) and the filler tests
# (unit/fill-comments.sh, unit/fill-markdown.sh) assert on, sourced beside the harness. The checker exits 1
# with a finding and 2 where it did not check, and it exits 0 with a line on stderr for an input it could not read,
# so a test that counts findings alone reads a run that measured no file as a clean one.

# read_prose_findings <checker> <dir> <checker-argument>...: run <checker> from <dir> and set PROSE_FINDINGS to each
# width and tie-ending finding with the line it names. The findings of the writing checks, which `--wrap` runs as well,
# are left out. Returns 1 where the checker could not run, a status above 1 or any line on stderr, with the reason
# in PROSE_FINDINGS.
read_prose_findings() {
    local checker="$1" dir="$2" out status=0 err
    shift 2
    err="$(mktemp "${TESTDIR}/checker-stderr.XXXXXX")"
    out="$(cd "${dir}" && python3 "${checker}" "$@" 2>"${err}")" || status=$?
    PROSE_FINDINGS=""
    if (( status > 1 )) || [[ -s "${err}" ]]; then
        PROSE_FINDINGS="the checker could not run (exit ${status}): $(head -c 300 "${err}")"
        return 1
    fi
    PROSE_FINDINGS="$(grep -E --no-group-separator -A1 -- \
        '^[^ ].*:[0-9]+: ((comment|document|header)-width|tie-ending) \[' <<<"${out}" || true)"
}

# write_checker_stubs <dir>: write into <dir> a checker for each state in which the released one did not check:
# `exit-2.py` exits 2 and prints on stdout alone, `stderr-at-0.py` exits 0 with a line on stderr.
write_checker_stubs() {
    printf 'print("an answer on stdout")\nraise SystemExit(2)\n' > "$1/exit-2.py"
    printf 'import sys\nprint("prose-check: cannot read page.md", file=sys.stderr)\n' > "$1/stderr-at-0.py"
}
