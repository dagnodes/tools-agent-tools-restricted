#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/integration/entrypoint-pin.sh
# Integration: the observed tier's reconciliation, driven through the deployed ai-tools-relabel-agent. The pure decision
# behind it is covered in tests/unit/entrypoint-verify.sh; what has no coverage without this file is the I/O around it
# -- which pin lands on disk, which one is deliberately left standing, and what the run tells the operator when it
# refuses.
#
# Three runs over one fixture agent, in the order a host meets them:
#
#   fresh                       -> a pin is written, KIND=observed
#   the same version, new bytes -> REFUSED: the pin is left byte-identical, a stale mark is filed beside it,
#                                  and the output names the two commands that replace the binary
#   a new version, new bytes    -> re-pinned, and the stale mark is cleared
#
# A fourth case switches the agent to the verified tier with a release manifest it cannot fetch: the pin stays,
# and the installed bytes against it decide the report -- the release-unverified mark the launch words its refusal
# from, its clear, or a changed binary under the pinned release.
#
# The third is the observed tier's stated LIMIT rather than a guarantee (updater.rule.md): both versions come
# from a package.json inside the toolchain, which the sandbox account owns, so on a DAC-only host this tier detects
# a rewrite that leaves the declared version alone, and no other change. It is asserted here so that changing it is
# a decision someone makes deliberately.
#
# Everything is a fixture: the manifest directory, the operator config, the launcher directory, and all three record
# directories are redirected through the root-only test hooks, so the host's own pins are never read or written --
# which matters more here than in most files, since corrupting a real pin refuses every launch on this host
# until the next reconcile. The SELinux half is switched off at the probe the labelling library reads (a `getenforce`
# stub answering `Disabled`), so the labelling this helper would otherwise perform cannot reach the policy store;
# the semanage stub beside it is the assertion that it did not. The stubs need a directory where a 0755 file is VISIBLE
# as executable: bash's PATH search asks access(2), which a noexec mount answers false, so a stub under such a /tmp is
# passed over and the real command runs in its place -- a fixture rule in the host's policy store. The testdir is used
# when it qualifies and a directory beside the operator's home otherwise. The runs go through a copy of the deployed
# file whose PATH line names the stub directory first; the switch is asserted to have taken before the first run
# and read back from the helper's own line after it. Run as root via sudo.

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"
require_root

readonly HELPER="/usr/local/libexec/ai-tools/ai-tools-relabel-agent"
readonly VERIFY_LIB="/usr/local/lib/ai-tools/entrypoint-verify.lib.sh"
section "entrypoint pin: the observed tier's reconciliation (integration)"

if [[ ! -x "${HELPER}" ]]; then
    skip "observed-pin reconciliation" "not installed at ${HELPER}"; finish; exit
fi
# shellcheck source=/dev/null
if ! source "${VERIFY_LIB}" 2>/dev/null || ! declare -F ai_tools_entrypoint_verify__get_stale_path >/dev/null 2>&1; then
    skip "observed-pin reconciliation" "the installed ${VERIFY_LIB} carries no stale-mark reader -- reinstall to cover it"
    finish; exit
fi

mktestdir

# ── The fixture host ─────────────────────────────────────────────────────────────────────────
# Every input the resolver reads must be root-owned and not group- or other-writable, or it refuses it
# and does not resolve any agent at all -- so the modes here are part of the fixture rather than housekeeping.
agents_dir="${TESTDIR}/agents.d"
launcher_dir="${TESTDIR}/bin"
pin_dir="${TESTDIR}/pins"
label_dir="${TESTDIR}/labels"
stale_dir="${TESTDIR}/stale"
package_dir="${TESTDIR}/toolchain/lib/node_modules/@test/pinprobe"
mkdir -p "${agents_dir}" "${launcher_dir}" "${pin_dir}" "${label_dir}" "${stale_dir}" "${package_dir}/bin"
chmod 0755 "${agents_dir}" "${launcher_dir}" "${pin_dir}" "${label_dir}" "${stale_dir}"

# can_mark_file_executable <dir> : succeed when a 0755 file created in <dir> answers `-x`, which is what bash's PATH
# search asks.
can_mark_file_executable() {
    local probe="$1/.x-probe.$$" ok=1
    printf '' > "${probe}" 2>/dev/null || return 1
    chmod 0755 "${probe}" 2>/dev/null || { rm -f "${probe}"; return 1; }
    [[ -x "${probe}" ]] && ok=0
    rm -f "${probe}"
    return "${ok}"
}
stub_bin="${TESTDIR}/stub-bin"
mkdir -p "${stub_bin}"
if ! can_mark_file_executable "${stub_bin}"; then
    mk_fixture_dir stub_bin "${PROJECTS_HOME}" pinstubs 2>/dev/null || stub_bin=""
fi
if [[ -z "${stub_bin}" ]] || ! can_mark_file_executable "${stub_bin}"; then
    skip "observed-pin reconciliation" "no directory here reports a 0755 file as executable (a noexec mount), so the SELinux half cannot be stubbed off"
    finish; exit
fi
chmod 0755 "${stub_bin}"

# The agent: no release_manifest_url, so the reconciliation takes the observed tier. Laid
# out under `lib/node_modules/<package>` because that is what the refusal's remedy is composed from -- the directory
# a forced reinstall has to remove.
printf '#!/bin/sh\nexit 0\n' > "${package_dir}/bin/pinprobe"
chmod 0755 "${package_dir}/bin/pinprobe"
printf '{"version":"1.2.3"}\n' > "${package_dir}/package.json"
ln -sfn "${package_dir}/bin/pinprobe" "${launcher_dir}/pinprobe"

cat > "${agents_dir}/pinprobe.conf" <<EOF
npm_package=@test/pinprobe
launcher=pinprobe
display_name=Pin Probe
entrypoint_fcontext=/opt/ai-tools/\\.nvm/versions/node/[^/]+/lib/node_modules/@test/pinprobe/bin/pinprobe
default_enable=yes
EOF
printf 'AI_TOOLS_AGENTS=agent-pinprobe\n' > "${TESTDIR}/operator.conf"
chmod 0644 "${agents_dir}/pinprobe.conf" "${TESTDIR}/operator.conf"

# The SELinux half, switched off at the probe that decides it: relabel.lib.sh reads `getenforce`, and `Disabled` is
# the answer that returns the library before its first `semanage` call, so the labelling cannot reach the policy store.
# `semanage` is stubbed beside it as the assertion rather than the mechanism: a run that reaches it records a line,
# and the file fails.
printf '#!/bin/sh\necho Disabled\n' > "${stub_bin}/getenforce"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s/semanage.log"\nexit 0\n' "${TESTDIR}" > "${stub_bin}/semanage"
chmod 0755 "${stub_bin}/getenforce" "${stub_bin}/semanage"

# The helper sets its own PATH as it starts (cli.rule.md, ref-section-g7c8), so the runs go through a copy
# of the deployed helper whose PATH line names the stub directory first, run as `bash <copy>` since the copy sits
# in the testdir.
readonly HELPER_PATH_LINE='PATH=/usr/sbin:/usr/bin:/sbin:/bin'
helper_copy="${TESTDIR}/ai-tools-relabel-agent"
sed "s|^${HELPER_PATH_LINE}\$|PATH=${stub_bin}:${HELPER_PATH_LINE#PATH=}|" -- "${HELPER}" > "${helper_copy}"

# run_reconcile [VAR=VAL ...] : run the copy of the deployed helper over the fixture host, with any further assignments
# in its environment, printing its combined output. Its exit status is the caller's to read.
run_reconcile() {
    env AI_TOOLS_AGENTS_DIR="${agents_dir}" \
        AI_TOOLS_OPERATOR_CONF="${TESTDIR}/operator.conf" \
        AI_TOOLS_LAUNCHER_DIR="${launcher_dir}" \
        AI_TOOLS_ENTRYPOINT_PIN_DIR="${pin_dir}" \
        AI_TOOLS_ENTRYPOINT_LABEL_DIR="${label_dir}" \
        AI_TOOLS_ENTRYPOINT_STALE_DIR="${stale_dir}" \
        AI_TOOLS_RELABEL_LOCK="${TESTDIR}/relabel.lock" \
        "$@" bash "${helper_copy}" 2>&1
}

# The switch is asserted BEFORE the first run, and the file stops here when it did not take: a run whose PATH search
# passes over the stubs registers the fixture's rule in the host's policy store, which no teardown here removes. Three
# readings, each of which stops the file: the copy differs from the deployed helper in its PATH line alone,
# so the helper's own text is what runs; the copy holds one PATH line, the rewritten one; and a shell given that line's
# value resolves both commands to the stubs.
copy_changes="$(diff -- "${HELPER}" "${helper_copy}" | grep '^[<>]' || true)"
copy_path="$(sed -n 's/^PATH=//p' -- "${helper_copy}")"
if [[ "${copy_changes}" != "< ${HELPER_PATH_LINE}"$'\n'"> PATH=${stub_bin}:${HELPER_PATH_LINE#PATH=}" \
   || "${copy_path}" != "${stub_bin}:${HELPER_PATH_LINE#PATH=}" ]]; then
    skip_required "observed-pin reconciliation" \
        "the installed ${HELPER} does not hold the line ${HELPER_PATH_LINE}, so no copy can name the stubs -- reinstall to cover it"
    finish; exit
fi
resolved_stubs="$(env -i PATH="${copy_path}" /usr/bin/bash -c 'command -v getenforce semanage' 2>/dev/null || true)"
if [[ "${resolved_stubs}" != "${stub_bin}/getenforce"$'\n'"${stub_bin}/semanage" \
   || "$("${stub_bin}/getenforce" 2>/dev/null)" != Disabled ]]; then
    fail "the stubs are not what the helper's PATH resolves (got: ${resolved_stubs}) -- no reconciliation run"
    finish; exit
fi

# ── (1) A fresh host records what is installed ───────────────────────────────────────────────
out="$(run_reconcile)" && rc=0 || rc=$?
if (( rc != 0 )); then
    fail "the first reconciliation over a fresh fixture failed (exit ${rc}): ${out}"
elif [[ ! -f "${pin_dir}/pinprobe" ]]; then
    fail "the first reconciliation wrote no pin"
else
    pass "a fresh entrypoint is pinned"
fi
# Read back from the helper's own report: the line it prints when the labelling library found no type to assign.
if grep -qF 'SELinux confinement inactive' <<<"${out}"; then
    pass "the labelling half read the stubbed probe and did not run"
else
    fail "the labelling half ran despite the stubbed probe -- inspect the host's policy store for a pinprobe rule: ${out}"
    finish; exit
fi
if grep -q '^KIND=observed$' "${pin_dir}/pinprobe" 2>/dev/null \
   && grep -q '^VERSION=1\.2\.3$' "${pin_dir}/pinprobe" 2>/dev/null; then
    pass "the pin records the observed tier and the installed version"
else
    fail "the pin does not carry KIND=observed at the installed version: $(cat "${pin_dir}/pinprobe" 2>/dev/null)"
fi
first_pin="$(cat "${pin_dir}/pinprobe")"
if [[ -e "${stale_dir}/pinprobe" ]]; then
    fail "a clean reconciliation filed a stale mark"
else
    pass "a clean reconciliation files no stale mark"
fi

# ── (2) The same version, different bytes: the one state no update explains ──────────────────
printf '#!/bin/sh\nexit 1\n' > "${package_dir}/bin/pinprobe"
out="$(run_reconcile)" && rc=0 || rc=$?
if (( rc == 0 )); then
    fail "a binary that changed under an unchanged version was accepted"
else
    pass "a binary that changed under an unchanged version fails the reconciliation"
fi
assert_msg MSG-U6H8 "${out}" "the refusal names the entrypoint that changed under its version"
assert_msg MSG-W6V4 "${out}" "the run ends by naming the toolchain as tampered"

# The pin is left EXACTLY as it was: that staleness is the gate. Re-recording here would bless the one change the tier
# exists to catch, and rewriting it in any other way would refuse a launch for the wrong reason.
if [[ "$(cat "${pin_dir}/pinprobe")" == "${first_pin}" ]]; then
    pass "the refused reconciliation left the pin byte-identical"
else
    fail "the pin was rewritten by a reconciliation that refused to re-record it"
fi

# And the refusal is now READABLE: without the mark beside it, both status reports render that untouched pin from its
# own VERSION and VERIFIED, green, while every launch of the agent is already failing.
if [[ -f "${stale_dir}/pinprobe" ]] \
   && grep -q '^STATE=stale$' "${stale_dir}/pinprobe" \
   && grep -q '^REASON=changed-under-same-version$' "${stale_dir}/pinprobe"; then
    pass "the refusal files a stale mark the status reports can read"
else
    fail "no stale mark was filed for a refused re-record: $(cat "${stale_dir}/pinprobe" 2>/dev/null)"
fi

# The remedy names the package directory, because the provisioning command alone is a no-op at a version that is already
# installed -- the failure mode of the remedy this replaced.
if grep -q "rm -rf -- ${package_dir}$" <<<"${out}" && grep -q 'system bootstrap' <<<"${out}"; then
    pass "the refusal names the package directory to remove before reprovisioning"
else
    fail "the refusal does not name the forced-reinstall commands: ${out}"
fi
# The removal runs as the sandbox account, so a link at a component of the path reaches what that account could already
# remove; no line of the remedy runs `rm` as root.
if grep -q "^ *sudo -u ${SANDBOX_USER} rm -rf -- ${package_dir}$" <<<"${out}" && ! grep -q 'sudo rm' <<<"${out}"; then
    pass "the removal is printed as a command run as ${SANDBOX_USER}"
else
    fail "the removal is not printed as a command run as ${SANDBOX_USER}: ${out}"
fi
# Every session ends before the package directory is removed, since a session executing from the package loses it
# when the directory goes: the refusal says so, leaving the operator to let a session finish, and `ai-tools stop` is
# the first command.
stop_line="$(grep -n -m1 '^ *atr stop$' <<<"${out}" | cut -d: -f1 || true)"
remove_line="$(grep -n -m1 "rm -rf -- ${package_dir}$" <<<"${out}" | cut -d: -f1 || true)"
if [[ -n "${stop_line}" && -n "${remove_line}" ]] && (( stop_line < remove_line )) \
        && grep -qF 'let each finish, or stop them all' <<<"${out}"; then
    pass "the forced-reinstall remedy stops every session before the removal"
else
    fail "the remedy does not name ai-tools stop ahead of the removal: ${out}"
fi

# ── (3) A new version with new bytes reads as an update ──────────────────────────────────────
# The tier's stated limit, asserted so that changing it takes a decision someone makes deliberately.
printf '{"version":"1.2.4"}\n' > "${package_dir}/package.json"
out="$(run_reconcile)" && rc=0 || rc=$?
if (( rc != 0 )); then
    fail "a version change with new bytes did not reconcile (exit ${rc}): ${out}"
elif grep -q '^VERSION=1\.2\.4$' "${pin_dir}/pinprobe"; then
    pass "a new version carrying new bytes is re-pinned -- the observed tier's stated limit"
else
    fail "the pin was not re-recorded at the new version: $(cat "${pin_dir}/pinprobe")"
fi
if [[ -e "${stale_dir}/pinprobe" ]]; then
    fail "the stale mark survived a reconciliation that re-recorded the pin -- status would report a healthy host as refusing"
else
    pass "re-recording the pin clears the stale mark"
fi

# ── (4) The verified tier, a release that cannot be verified ─────────────────────────────────
# The fixture agent declares a release manifest at an address that refuses the connection, so every run here
# that does not reuse its pin reaches the unable-to-verify branch. Each case sets the pin and the mark, and asserts
# the outcome the decision's table gives (entrypoint-verify.lib.sh) on disk and in the run's output; the reuse control
# in (4g) is the one run that answers from the pin instead.
if ! declare -F ai_tools_entrypoint_verify__evaluate_unverified_release_stale_mark >/dev/null 2>&1; then
    skip "unverified release" "the installed ${VERIFY_LIB} carries no unverified-release decision -- reinstall to cover it"
else
    printf 'fixture key, never read: the manifest fetch fails first\n' > "${TESTDIR}/release-key.asc"
    chmod 0644 "${TESTDIR}/release-key.asc"
    cat >> "${agents_dir}/pinprobe.conf" <<EOF
release_manifest_url=https://127.0.0.1:9/{version}/manifest.json
release_key=${TESTDIR}/release-key.asc
release_fingerprint=0123456789ABCDEF0123456789ABCDEF01234567
EOF
    installed_sha256="$(sha256sum -- "${package_dir}/bin/pinprobe")"
    installed_sha256="${installed_sha256%% *}"
    other_sha256="$(printf '%064d' 0)"
    # pin_fixture <version> <sha256> : a verified-tier pin.
    pin_fixture() {
        printf 'AGENT=pinprobe\nVERSION=%s\nSHA256=%s\nKIND=verified\nVERIFIED=1970-01-01T00:00:00Z\n' "$1" "$2" \
            > "${pin_dir}/pinprobe"
        chmod 0644 "${pin_dir}/pinprobe"
    }

    # (4a) Another release, other bytes.
    pin_fixture 1.2.3 "${other_sha256}"
    rm -f -- "${stale_dir}/pinprobe"
    unverified_pin="$(cat "${pin_dir}/pinprobe")"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )); then
        pass "a release that cannot be verified leaves the run at exit 0"
    else
        fail "the reconcile failed on a release it could not verify (exit ${rc}): ${out}"
    fi
    assert_msg MSG-B6H9 "${out}" "the run names the release it could not verify"
    assert_msg MSG-E9R7 "${out}" "the run says the pin holds another release and launches refuse"
    if [[ "$(cat "${pin_dir}/pinprobe")" == "${unverified_pin}" ]]; then
        pass "the previous release's pin is left byte-identical"
    else
        fail "the pin was rewritten by a reconcile that could not verify the release"
    fi
    if grep -q '^STATE=stale$' "${stale_dir}/pinprobe" 2>/dev/null \
       && grep -q '^REASON=release-unverified$' "${stale_dir}/pinprobe" \
       && grep -q '^VERSION=1\.2\.4$' "${stale_dir}/pinprobe" \
       && grep -q "^SHA256=${installed_sha256}$" "${stale_dir}/pinprobe"; then
        pass "the run files a release-unverified mark for the installed release, bound to the bytes it read"
    else
        fail "no release-unverified mark bound to the installed bytes was filed: $(cat "${stale_dir}/pinprobe" 2>/dev/null)"
    fi

    # (4b) Another release, other bytes, under the mark of a changed binary: the mark stays.
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=signature-mismatch\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    tamper_mark="$(cat "${stale_dir}/pinprobe")"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ "$(cat "${stale_dir}/pinprobe" 2>/dev/null)" == "${tamper_mark}" ]] \
            && ! grep -q 'MSG-E9R7' <<<"${out}"; then
        pass "an unverified release leaves a signature-mismatch mark as it is, at exit 0"
    else
        fail "an unverified release replaced a signature-mismatch mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null)"
    fi
    assert_msg MSG-Y9F4 "${out}" "the run names the mark of a changed binary it kept"
    if grep -q "rm -rf -- ${package_dir}$" <<<"${out}"; then
        pass "the kept mark is named with the commands that replace the binary"
    else
        fail "the kept mark is not named with the reinstall remedy: ${out}"
    fi

    # (4c) Another release carrying the pinned bytes launches, so an unverified-release mark no longer describes it.
    pin_fixture 1.2.3 "${installed_sha256}"
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=release-unverified\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ ! -e "${stale_dir}/pinprobe" ]] && ! grep -q 'MSG-E9R7' <<<"${out}"; then
        pass "the pinned bytes under another release clear the release-unverified mark"
    else
        fail "the pinned bytes left the release-unverified mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi
    # A binary restored to the pinned bytes launches, and resolves a mark about bytes against the pin.
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=changed-under-same-version\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ ! -e "${stale_dir}/pinprobe" ]] && grep -qF 'matches its pin' <<<"${out}"; then
        pass "restored pinned bytes clear a changed-under-same-version mark, and the run says the binary matches its pin"
    else
        fail "restored pinned bytes left a changed-under-same-version mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi
    # The pinned bytes under a signature-mismatch mark: the mark stays, and is named.
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=signature-mismatch\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    signature_mark="$(cat "${stale_dir}/pinprobe")"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ "$(cat "${stale_dir}/pinprobe" 2>/dev/null)" == "${signature_mark}" ]] \
            && grep -qF 'matches its pin' <<<"${out}"; then
        pass "matching bytes leave a signature-mismatch mark as it is, and the run says the binary matches its pin"
    else
        fail "matching bytes changed or cleared a signature-mismatch mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi
    assert_msg MSG-E9Y2 "${out}" "the run names the signature failure that stands"
    rm -f -- "${stale_dir}/pinprobe"

    # (4d) The pinned release with the pinned bytes: the launch starts it, and no mark is filed.
    pin_fixture 1.2.4 "${installed_sha256}"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ ! -e "${stale_dir}/pinprobe" ]]; then
        pass "the pinned release with the pinned bytes takes no mark"
    else
        fail "the pinned release with the pinned bytes took a mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi

    # (4e) The pinned release with other bytes: the change is reported with its remedy, and the run exits 0 and reaches
    # the labelling.
    pin_fixture 1.2.4 "${other_sha256}"
    changed_pin="$(cat "${pin_dir}/pinprobe")"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && grep -qF 'SELinux confinement inactive' <<<"${out}"; then
        pass "a changed binary found while the release could not be verified leaves exit 0, and the labelling half runs"
    else
        fail "a changed binary found without verification stopped the run before its labelling (exit ${rc}): ${out}"
    fi
    assert_msg MSG-U6H8 "${out}" "the unverified run names the entrypoint that changed under its version"
    if [[ "$(cat "${pin_dir}/pinprobe")" == "${changed_pin}" ]] \
       && grep -q '^REASON=changed-under-same-version$' "${stale_dir}/pinprobe" 2>/dev/null \
       && grep -q "rm -rf -- ${package_dir}$" <<<"${out}"; then
        pass "the pin is left as it is, the mark names the change, and the remedy names the package directory"
    else
        fail "the changed binary was not reported as the observed tier reports it: $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi

    # (4f) No pin: the launch starts the binary unpinned unless verification is required, and the run says so.
    rm -f -- "${pin_dir}/pinprobe" "${stale_dir}/pinprobe"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ ! -e "${stale_dir}/pinprobe" ]] && grep -qF 'no pin is recorded' <<<"${out}"; then
        pass "an unverified release with no pin files no mark and says the sessions start unpinned"
    else
        fail "an unverified release with no pin was not reported as unpinned (exit ${rc}): ${out}"
    fi
    # No pin, and a signature failure an earlier run recorded: the finding stands and is named.
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=signature-mismatch\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    out="$(run_reconcile)" && rc=0 || rc=$?
    if (( rc == 0 )) && grep -q '^REASON=signature-mismatch$' "${stale_dir}/pinprobe" 2>/dev/null \
            && grep -qF 'no pin is recorded' <<<"${out}"; then
        pass "with no pin, a signature failure stands and the run says the sessions start unpinned"
    else
        fail "with no pin, the signature failure was not kept beside the unpinned line (exit ${rc}): ${out}"
    fi
    assert_msg MSG-E9Y2 "${out}" "the run names the finding that stands with no pin"

    # (4g) Pin reuse, the unattended callers' path: a reusable pin with a mark beside it takes the full verification,
    # and the mark stays. The control is the same pin with no mark, which must take the reuse path, so a run
    # that never reached it cannot pass as the refusal to reuse.
    reuse_inputs="$(ai_tools_entrypoint_verify__calculate_inputs_digest 'https://127.0.0.1:9/{version}/manifest.json' \
                        "${TESTDIR}/release-key.asc" 0123456789ABCDEF0123456789ABCDEF01234567 2>/dev/null || true)"
    printf 'AGENT=pinprobe\nVERSION=1.2.4\nSHA256=%s\nKIND=verified\nVERIFIED=1970-01-01T00:00:00Z\nINPUTS=%s\n' \
        "${installed_sha256}" "${reuse_inputs}" > "${pin_dir}/pinprobe"
    chmod 0644 "${pin_dir}/pinprobe"
    rm -f -- "${stale_dir}/pinprobe"
    out="$(run_reconcile AI_TOOLS_ENTRYPOINT_PIN_REUSE=1)" && rc=0 || rc=$?
    if [[ ! "${reuse_inputs}" =~ ^[0-9a-f]{64}$ ]]; then
        fail "control: the fixture's inputs digest could not be computed, so the reuse case proves nothing"
    elif (( rc == 0 )) && grep -qF 'signature not re-checked' <<<"${out}"; then
        pass "control: a reusable pin with no mark is reused without a manifest fetch"
    else
        fail "control: a reusable pin with no mark was not reused (exit ${rc}): ${out}"
    fi
    printf 'AGENT=pinprobe\nSTATE=stale\nVERSION=1.2.4\nREASON=signature-mismatch\nDETECTED=1970-01-01T00:00:00Z\n' \
        > "${stale_dir}/pinprobe"
    signature_mark="$(cat "${stale_dir}/pinprobe")"
    out="$(run_reconcile AI_TOOLS_ENTRYPOINT_PIN_REUSE=1)" && rc=0 || rc=$?
    if (( rc == 0 )) && ! grep -qF 'signature not re-checked' <<<"${out}" \
            && [[ "$(cat "${stale_dir}/pinprobe" 2>/dev/null)" == "${signature_mark}" ]]; then
        pass "a pin with a signature-mismatch mark beside it is not reused, and the mark stays"
    else
        fail "a reusable pin cleared or bypassed a signature-mismatch mark (exit ${rc}): $(cat "${stale_dir}/pinprobe" 2>/dev/null) ${out}"
    fi
    assert_msg MSG-B6H9 "${out}" "the run with a mark standing took the verification instead of the reuse"
fi

# ── (5) Two agents: a failed pin step does not stop the labelling ───────────────────────────
# One agent's binary changes under its unchanged version while a second agent is clean. The run labels both, files both
# label records and ends non-zero with MSG-W6V4 as its last coded line. The labelling reaches the policy store, so it is
# replaced at the source line the helper loads relabel.lib.sh by: the copy loads a wrapper that sources the real library
# and then answers ai_tools_relabel__label_agent_paths with a fixed report, so each record the run files is the run's
# own reading of that report. The copy differs from the deployed helper in its PATH line and that source line alone,
# which is asserted before it runs. The DAC-only case runs the copy of (1) over the same pair, and a copy whose verifier
# path names a file that does not exist closes under MSG-H9M5 without writing a pin or a label record.
pair_root="${TESTDIR}/pair"
pair_agents="${pair_root}/agents.d"; pair_links="${pair_root}/bin"
pair_pins="${pair_root}/pins"; pair_labels="${pair_root}/labels"; pair_stale="${pair_root}/stale"
mkdir -p "${pair_agents}" "${pair_links}" "${pair_pins}" "${pair_labels}" "${pair_stale}"
chmod 0755 "${pair_root}" "${pair_agents}" "${pair_links}" "${pair_pins}" "${pair_labels}" "${pair_stale}"
for pair_agent in pairprobe pairpeer; do
    pair_package="${pair_root}/toolchain/lib/node_modules/@test/${pair_agent}"
    mkdir -p "${pair_package}/bin"
    printf '#!/bin/sh\nexit 0\n' > "${pair_package}/bin/${pair_agent}"
    chmod 0755 "${pair_package}/bin/${pair_agent}"
    printf '{"version":"2.0.0"}\n' > "${pair_package}/package.json"
    ln -sfn "${pair_package}/bin/${pair_agent}" "${pair_links}/${pair_agent}"
    printf 'npm_package=@test/%s\nlauncher=%s\ndisplay_name=%s\nentrypoint_fcontext=/opt/ai-tools/\\.nvm/versions/node/[^/]+/lib/node_modules/@test/%s/bin/%s\ndefault_enable=yes\n' \
        "${pair_agent}" "${pair_agent}" "${pair_agent}" "${pair_agent}" "${pair_agent}" > "${pair_agents}/${pair_agent}.conf"
    chmod 0644 "${pair_agents}/${pair_agent}.conf"
done
printf 'AI_TOOLS_AGENTS=agent-pairprobe, agent-pairpeer\n' > "${pair_root}/operator.conf"
chmod 0644 "${pair_root}/operator.conf"
pair_probe_entry="${pair_root}/toolchain/lib/node_modules/@test/pairprobe/bin/pairprobe"
pair_peer_entry="${pair_root}/toolchain/lib/node_modules/@test/pairpeer/bin/pairpeer"
{
    printf 'source /usr/local/lib/ai-tools/relabel.lib.sh\n'
    printf 'ai_tools_relabel__label_agent_paths() {\n'
    printf "    printf 'ok %%s\\\\nagent pairprobe ok\\\\nok %%s\\\\nagent pairpeer ok\\\\n' '%s' '%s'\n" \
        "${pair_probe_entry}" "${pair_peer_entry}"
    printf '    return 0\n}\n'
} > "${pair_root}/relabel-stub.lib.sh"
chmod 0644 "${pair_root}/relabel-stub.lib.sh"
readonly HELPER_RELABEL_LINE='source /usr/local/lib/ai-tools/relabel.lib.sh'
readonly HELPER_VERIFY_LINE='readonly ENTRYPOINT_VERIFY_LIB="/usr/local/lib/ai-tools/entrypoint-verify.lib.sh"'
pair_copy="${pair_root}/ai-tools-relabel-agent"
awk -v from="${HELPER_RELABEL_LINE}" -v to="source ${pair_root}/relabel-stub.lib.sh" \
    '$0 == from { print to; next } { print }' "${helper_copy}" > "${pair_copy}"
verifier_load_fixture_copy="${pair_root}/ai-tools-relabel-agent-no-verifier"
awk -v from="${HELPER_VERIFY_LINE}" -v to="readonly ENTRYPOINT_VERIFY_LIB=\"${pair_root}/absent.lib.sh\"" \
    '$0 == from { print to; next } { print }' "${pair_copy}" > "${verifier_load_fixture_copy}"
# run_relabel_for_agent_pair <copy> : the copy over the pair fixture, combined output; the exit status is the caller's
# to read.
run_relabel_for_agent_pair() {
    env AI_TOOLS_AGENTS_DIR="${pair_agents}" AI_TOOLS_OPERATOR_CONF="${pair_root}/operator.conf" \
        AI_TOOLS_LAUNCHER_DIR="${pair_links}" AI_TOOLS_ENTRYPOINT_PIN_DIR="${pair_pins}" \
        AI_TOOLS_ENTRYPOINT_LABEL_DIR="${pair_labels}" AI_TOOLS_ENTRYPOINT_STALE_DIR="${pair_stale}" \
        AI_TOOLS_RELABEL_LOCK="${TESTDIR}/relabel.lock" bash "$1" 2>&1
}
# find_last_message_code <output> : the last message code in <output>.
find_last_message_code() { grep -xE 'MSG-[A-Z][0-9][A-Z][0-9]' <<< "$1" | tail -n 1 || true; }
# read_label_record_result <agent> : the RESULT of the agent's label record, or `none`.
read_label_record_result() {
    local result
    result="$(sed -n 's/^RESULT=//p' "${pair_labels}/$1" 2>/dev/null || true)"
    printf '%s' "${result:-none}"
}
pair_changes="$(diff -- "${HELPER}" "${pair_copy}" | grep -c '^[<>]' || true)"
verifier_load_fixture_changes="$(diff -- "${pair_copy}" "${verifier_load_fixture_copy}" | grep -c '^[<>]' || true)"
if [[ "${pair_changes}" != 4 ]] || ! grep -qxF "source ${pair_root}/relabel-stub.lib.sh" "${pair_copy}" \
        || [[ "${verifier_load_fixture_changes}" != 2 ]]; then
    fail "setup: the pair copies do not differ from the deployed helper in their PATH, labelling and verifier lines alone (${pair_changes}, ${verifier_load_fixture_changes} changed lines)"
else
    # (5a) The control: both agents pinned and labelled, exit 0.
    out="$(run_relabel_for_agent_pair "${pair_copy}")" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ -f "${pair_pins}/pairprobe" && -f "${pair_pins}/pairpeer" ]] \
            && [[ "$(read_label_record_result pairprobe)" == ok && "$(read_label_record_result pairpeer)" == ok ]]; then
        pass "control: a clean run over two agents pins and labels both and exits 0"
    else
        fail "control: the clean run over two agents (exit ${rc}): ${out}"
    fi
    # (5b) A kept observed pin root reads and the launch does not is rewritten at 0644, beside a run that keeps
    # a readable one byte for byte.
    pair_pin_before="$(cat "${pair_pins}/pairprobe")"
    out="$(run_relabel_for_agent_pair "${pair_copy}")" && rc=0 || rc=$?
    if [[ "$(cat "${pair_pins}/pairprobe")" == "${pair_pin_before}" ]]; then
        pass "control: a readable pin the run keeps is left byte for byte"
    else
        fail "control: a kept, readable pin was rewritten"
    fi
    chmod 0600 "${pair_pins}/pairprobe"
    out="$(run_relabel_for_agent_pair "${pair_copy}")" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ "$(stat -c '%a' -- "${pair_pins}/pairprobe")" == 644 ]] \
            && grep -q '^VERSION=2\.0\.0$' "${pair_pins}/pairprobe"; then
        pass "a kept observed pin at 0600 is rewritten at 0644, so the launch reads it"
    else
        fail "a kept pin at 0600 was left at $(stat -c '%a' -- "${pair_pins}/pairprobe") (exit ${rc}): ${out}"
    fi
    # (5c) One agent's binary changes under its version: both agents are labelled and filed, and the run ends on W6V4.
    pair_pin_before="$(cat "${pair_pins}/pairprobe")"
    printf '#!/bin/sh\nexit 1\n' > "${pair_probe_entry}"
    rm -f -- "${pair_labels:?}"/*
    out="$(run_relabel_for_agent_pair "${pair_copy}")" && rc=0 || rc=$?
    if (( rc != 0 )) && [[ "$(find_last_message_code "${out}")" == MSG-W6V4 ]]; then
        pass "a failed pin step ends the run non-zero with MSG-W6V4 as its last coded line"
    else
        fail "a failed pin step: exit ${rc}, last code '$(find_last_message_code "${out}")': ${out}"
    fi
    if [[ "$(read_label_record_result pairpeer)" == ok && "$(read_label_record_result pairprobe)" == ok ]]; then
        pass "the run labelled and filed both agents, the clean one and the one whose pin step failed"
    else
        fail "the label records read pairpeer=$(read_label_record_result pairpeer) pairprobe=$(read_label_record_result pairprobe) after a failed pin step"
    fi
    if [[ "$(cat "${pair_pins}/pairprobe")" == "${pair_pin_before}" ]] \
            && grep -q '^REASON=changed-under-same-version$' "${pair_stale}/pairprobe" 2>/dev/null; then
        pass "the changed agent's pin is left as it was and its stale mark is filed"
    else
        fail "the changed agent's pin or stale mark is not as the refusal leaves them"
    fi
    # (5d) The same failure on a host without the SELinux layer, through the copy of (1): the records read skipped,
    # and the run still ends non-zero on W6V4.
    rm -f -- "${pair_labels:?}"/*
    out="$(run_relabel_for_agent_pair "${helper_copy}")" && rc=0 || rc=$?
    if (( rc != 0 )) && [[ "$(find_last_message_code "${out}")" == MSG-W6V4 ]] && grep -qF 'SELinux confinement inactive' <<<"${out}" \
            && [[ "$(read_label_record_result pairpeer)" == skipped ]]; then
        pass "without the SELinux layer a failed pin step still ends the run non-zero on MSG-W6V4, the records filed skipped"
    else
        fail "without the SELinux layer: exit ${rc}, last code '$(find_last_message_code "${out}")', pairpeer=$(read_label_record_result pairpeer): ${out}"
    fi
    # (5e) A verifier that does not load: every agent is labelled, no pin and no label record is written, and the run
    # closes on H9M5.
    printf '#!/bin/sh\nexit 0\n' > "${pair_probe_entry}"
    rm -f -- "${pair_pins:?}"/* "${pair_labels:?}"/* "${pair_stale:?}"/*
    out="$(run_relabel_for_agent_pair "${verifier_load_fixture_copy}")" && rc=0 || rc=$?
    if (( rc != 0 )) && [[ "$(find_last_message_code "${out}")" == MSG-H9M5 ]] \
            && [[ -z "$(ls -A "${pair_pins}")" && -z "$(ls -A "${pair_labels}")" ]] \
            && grep -qF 'labelled' <<<"${out}"; then
        pass "a verifier that does not load labels the agents, writes no pin or label record, and ends on MSG-H9M5"
    else
        fail "a verifier that does not load: exit ${rc}, last code '$(find_last_message_code "${out}")', pins '$(ls -A "${pair_pins}")', labels '$(ls -A "${pair_labels}")': ${out}"
    fi
    # (5f) A verifier that loads without one of the functions the helper calls is one that did not load: the copy's
    # verifier path names a wrapper that sources the real library and then removes its label writer.
    printf 'source %s\nunset -f ai_tools_entrypoint_verify__write_label\n' "${VERIFY_LIB}" \
        > "${pair_root}/partial-verify.lib.sh"
    chmod 0644 "${pair_root}/partial-verify.lib.sh"
    partial_copy="${pair_root}/ai-tools-relabel-agent-partial"
    awk -v from="${HELPER_VERIFY_LINE}" -v to="readonly ENTRYPOINT_VERIFY_LIB=\"${pair_root}/partial-verify.lib.sh\"" \
        '$0 == from { print to; next } { print }' "${pair_copy}" > "${partial_copy}"
    rm -f -- "${pair_pins:?}"/* "${pair_labels:?}"/* "${pair_stale:?}"/*
    out="$(run_relabel_for_agent_pair "${partial_copy}")" && rc=0 || rc=$?
    if [[ "$(diff -- "${pair_copy}" "${partial_copy}" | grep -c '^[<>]' || true)" != 2 ]]; then
        fail "setup: the partial-verifier copy differs from the pair copy in more than its verifier line"
    elif (( rc != 0 )) && [[ "$(find_last_message_code "${out}")" == MSG-H9M5 ]] \
            && [[ -z "$(ls -A "${pair_pins}")" && -z "$(ls -A "${pair_labels}")" ]]; then
        pass "a verifier missing one function the helper calls closes on MSG-H9M5 and writes no pin or label record"
    else
        fail "a verifier missing its label writer: exit ${rc}, last code '$(find_last_message_code "${out}")', pins '$(ls -A "${pair_pins}")', labels '$(ls -A "${pair_labels}")': ${out}"
    fi
fi

# ── No write reached the policy store ────────────────────────────────────────────────────────
# The point of the stubs: this file drives a helper whose second half writes SELinux file-context rules, and a suite
# that registered one against a fixture path could strand it in the host's policy on a failed run.
if [[ -s "${TESTDIR}/semanage.log" ]]; then
    fail "the reconciliation called semanage: $(cat "${TESTDIR}/semanage.log")"
else
    pass "no reconciliation in this file reached the policy store"
fi

finish
