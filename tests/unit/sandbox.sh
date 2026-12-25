#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# tests/unit/sandbox.sh
# Unit test for the pure decisions behind the ai-tools.sh flows -- the ai-tools.projects.clone pair, the precondition
# ai-tools.projects.create's skipped prompts rest on (is_project_tree_pristine), the sealed-setgid scan's report
# of a walk it could not start or finish (find_sealed_setgid_directories), the .git and filemode readings the claim
# takes as unknown (read_project_state), the exclusion reader whose list the claim-time scans prune their walks
# with (allowlist_exclusions), the re-claim's SELinux drift scan (label_drift_scan), and the checks the claim runs
# after its Apply block (claim_verify_label, claim_verify_group), and both ends of the owner-side read the claim makes
# them through (cmd_project_inspect's record stream, and the claim's parser of it). The clone's open steps
# (clone_privately, the reading that stops the opening ahead of its first write, normalize_clone, the order
# sandbox_finalize runs them and the root helpers in, and its read-back, clone_access_ready) are driven too, the group
# a clone holds as an operator outside SANDBOX_GROUP among them.
#
# The ai-tools.projects.clone pair:
#   * sandbox_default_branch -- composes the DEFAULT sandbox branch (sandbox/<leaf-of-from>) with no
#     host or operator identity in it; the operator overrides the whole name with `--branch`, so this
#     only pins the default shape and the leaf extraction.
#   * sandbox_resolve_base -- resolves the base branch to fork from (a local branch, a
#     <remote>/<base>, or any commit-ish), so the sandbox branch can be based on something OTHER than
#     the current HEAD (e.g. main for a hotfix) and a base that cannot be forked is refused BEFORE
#     any push/clone.
# These are the flow's inputs-with-consequences; the interactive shell around them (tty prompts,
# the remote push, the sandbox-area clone) is not driven here -- it needs a terminal, credentials,
# and the real sandbox tree.
#
# The CLI carries a sourced-guard, so this loads it to expose its functions without running the gates or dispatch. It
# must be sourced AS THE PROJECTS USER: ai-tools refuses to run (even to be sourced) as root or the sandbox account.
# Fixtures live in the /tmp testdir, owned by that user so its git can read them. Run as root via sudo (suite contract).

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/harness.sh"

readonly CLI="/usr/local/bin/ai-tools"
section "sandbox: create-flow helpers (unit)"

if [[ ! -x "${CLI}" ]]; then
    skip "sandbox create-flow helpers" "CLI not installed at ${CLI}"; finish; exit
fi
if ! command -v git >/dev/null 2>&1; then
    skip "sandbox create-flow helpers" "git not available"; finish; exit
fi

# call <helper> <args...> : source the CLI as the projects user (sourced-guard skips gates/dispatch) and run one helper,
# echoing its stdout; returns the helper's exit status. $0 is set to "_" so the guard sees BASH_SOURCE[0] (the CLI path)
# != $0 and returns from the source.
call() {
    local helper="$1"; shift
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- bash -c '
        helper="$1"; cli="$2"; shift 2
        # The CLI reads its command from the positional parameters and shifts them as it goes, so the helper'"'"'s
        # arguments are held aside and the source sees none.
        args=("$@"); set --
        source "${cli}" >/dev/null 2>&1 || exit 99
        "${helper}" "${args[@]}"
    ' _ "${helper}" "${CLI}" "$@"
}

# call_script <script> <args...> : like call, running <script> in the sourced CLI's shell with the arguments held
# in `args`, for a helper that publishes its result as arrays rather than on stdout, or one whose dependency the case
# shadows with a shell function ahead of the call.
call_script() {
    local script="$1"; shift
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- bash -c '
        script="$1"; cli="$2"; shift 2
        args=("$@"); set --
        source "${cli}" >/dev/null 2>&1 || exit 99
        eval "${script}"
    ' _ "${script}" "${CLI}" "$@"
}

# Sourceable-and-defines probe: an install missing a required lib exits 3 on source -- skip cleanly.
# shellcheck disable=SC2016  # the $1 is for the inner `bash -c`, not this shell -- do not expand here
if ! runuser -u "${PROJECTS_USER}" -- bash -c \
        'source "$1" >/dev/null 2>&1; declare -F sandbox_default_branch >/dev/null 2>&1 \
            && declare -F sandbox_resolve_base >/dev/null 2>&1 \
            && declare -F _ai_tools__find_clone_opening_conflict >/dev/null 2>&1' _ "${CLI}"; then
    skip "sandbox create-flow helpers" "CLI not sourceable or helpers absent (a partial install, or one older than this checkout?)"
    finish; exit
fi

# ── sandbox_default_branch ────────────────────────────────────────────────────────────────────
# The default is sandbox/<leaf>, leaf = the from-ref's last component, with NO host/operator identity -- so it is stable
# whoever runs it and wherever, and does not leak either into the branch name.
def_is() {  # def_is <from> <expected>
    local got; got="$(call sandbox_default_branch "$1")" \
        && [[ "${got}" == "$2" ]] \
        && pass "default_branch '${1}' -> '${2}'" \
        || fail "default_branch '${1}' -> '${got:-<empty/err>}', expected '${2}'"
}
def_is "develop"                     "sandbox/develop"    # plain branch
def_is "main"                        "sandbox/main"
def_is "origin/master"               "sandbox/master"     # remote-qualified -> leaf only
def_is "feature/x"                   "sandbox/x"          # hierarchical -> last component
def_is "refs/remotes/origin/release" "sandbox/release"    # fully-qualified ref -> leaf only

# ── sandbox_resolve_base ──────────────────────────────────────────────────────────────────────
mktestdir
repo="${TESTDIR}/src"; bare="${TESTDIR}/remote.git"
git init -q -b main "${repo}"
git -C "${repo}" config user.email t@example.invalid
git -C "${repo}" config user.name  "sandbox test"
: > "${repo}/f"; git -C "${repo}" add f; git -C "${repo}" commit -qm init
git init -q --bare "${bare}"
git -C "${repo}" remote add origin "${bare}"
git -C "${repo}" push -q origin main
git -C "${repo}" branch develop                 # local-only branch
git -C "${repo}" branch release                 # will become remote-only
git -C "${repo}" push -q origin release
git -C "${repo}" branch -D release
git -C "${repo}" fetch -q origin                # populate refs/remotes/origin/*
# Own the fixture as the projects user so its git (run under runuser) is not "dubious ownership".
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${repo}" "${bare}"

base_is() {  # base_is <base> <expected-ref>
    local got; got="$(call sandbox_resolve_base "${repo}" origin "$1")" \
        && [[ "${got}" == "$2" ]] \
        && pass "resolve_base '${1}' -> '${2}'" \
        || fail "resolve_base '${1}' -> '${got:-<empty/err>}', expected '${2}'"
}

base_is develop develop                                 # local branch resolves to itself
base_is main    main                                    # local (and remote) -> local wins
base_is release "refs/remotes/origin/release"           # remote-only -> remote-tracking ref
if call sandbox_resolve_base "${repo}" origin nope >/dev/null 2>&1; then
    fail "resolve_base accepted a nonexistent base"
else
    pass "resolve_base refuses a base that is not a branch, remote branch, or ref"
fi

# ── is_project_tree_pristine ──────────────────────────────────────────────────────────────────────────
# The predicate ai-tools.projects.create's flow rests on, and the reason it is pinned here rather than left to the CLI
# test: what it gates is the SECRET SCAN. A claim skips that scan, the git-history prompt, and the proceed confirm
# when this returns 0, so every way it could wrongly say yes is a way to grant an agent access to a tree no scan has
# covered. It must answer for the tree as it is on disk -- never for what a caller asserts about it -- so the cases are
# the states that must read as NOT pristine.
section "is_project_tree_pristine: the precondition behind ai-tools.projects.create's skipped prompts (unit)"

pristine() { call is_project_tree_pristine "$1"; }

# Fixtures are built AS ROOT and handed over at the end, the same way the repo fixture is. The predicate only reads
# the tree, so what matters is that the projects user can read it when `call` runs; driving each mkdir/git
# through runuser instead would make every fixture line a command that can fail under `set -e` for reasons unrelated
# to what is being tested.
work="${TESTDIR}/pristine"
fresh="${work}/fresh"
bare="${work}/bare"
mkdir -p "${fresh}" "${bare}"
git init -q "${fresh}"
printf '# fresh\n' > "${fresh}/README.md"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${work}"

if pristine "${fresh}"; then
    pass "a freshly created project (empty repo + README) reads as pristine"
else
    fail "a freshly created project was not recognised as pristine"
fi

# A secret-named file is the exact thing the skipped scan exists to catch, so its presence has to put the scan back.
printf 'TOKEN=x\n' > "${fresh}/.env"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${fresh}/.env"
if pristine "${fresh}"; then
    fail "a tree containing .env still read as pristine -- the secret scan would be skipped"
else
    pass "any file beyond the README makes a tree non-pristine (the secret scan runs)"
fi
rm -f "${fresh}/.env"

# A file nested deeper counts too: a check that only looked at the top level would miss it.
mkdir -p "${fresh}/sub"
printf 'x\n' > "${fresh}/sub/deep.txt"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${fresh}/sub"
if pristine "${fresh}"; then
    fail "a nested file still read as pristine -- the check is not walking the tree"
else
    pass "a file nested below the root makes a tree non-pristine"
fi
rm -rf "${fresh}/sub"

# Commits are the other half: the git-history prompt is inferred to yes only because a repository with no commits
# has no history to expose.
git -C "${fresh}" -c user.email=t@example.invalid -c user.name=t add -A
git -C "${fresh}" -c user.email=t@example.invalid -c user.name=t commit -qm first
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${fresh}"
if pristine "${fresh}"; then
    fail "a repository with a commit read as pristine -- history would be shared unasked"
else
    pass "a repository carrying any commit is not pristine (the history prompt returns)"
fi

# An empty directory with no repository at all is still pristine: the predicate is about contents,
# and ai-tools.projects.create's git init failing is a warning, not a reason to rescan an empty tree.
if pristine "${bare}"; then
    pass "an empty directory with no repository is pristine"
else
    fail "an empty directory was not recognised as pristine"
fi

# A reading the projects user cannot make is not an empty tree: `find` and `git rev-parse` see an unread tree the way
# they see an empty one, so each of these must read as NOT pristine. The fresh tree of the first case, rebuilt, is
# the control each fixture is a variation of.
mk_fresh() {  # mk_fresh <dir> : an empty repository and a README, owned by the projects user
    mkdir -p "$1"; git init -q "$1"; printf '# fresh\n' > "$1/README.md"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"
}
control="${work}/control"; mk_fresh "${control}"
if pristine "${control}"; then
    pass "control: a rebuilt fresh project reads as pristine"
else
    fail "control: a rebuilt fresh project did not read as pristine -- the cases below prove nothing"
fi

unlistable_project="${work}/unlisted"; mk_fresh "${unlistable_project}"
chown root:root "${unlistable_project}"; chmod 0711 "${unlistable_project}"
if pristine "${unlistable_project}"; then
    fail "a root the projects user cannot list read as pristine -- the secret scan would be skipped unread"
else
    pass "a root the projects user cannot list is not pristine"
fi

sealed_sub="${work}/sealed-sub"; mk_fresh "${sealed_sub}"
mkdir "${sealed_sub}/private"; printf 'TOKEN=x\n' > "${sealed_sub}/private/.env"; chmod 0700 "${sealed_sub}/private"
if pristine "${sealed_sub}"; then
    fail "a subdirectory the projects user cannot read read as pristine -- its .env went unscanned"
else
    pass "a subdirectory the walk cannot read makes a tree non-pristine"
fi

# Another account's .git, which the projects user's git refuses by its ownership check: the shape a `--for` create
# leaves, where the claim reads a target-owned repository as the invoker.
foreign_git="${work}/foreign-git"; mk_fresh "${foreign_git}"
chown -R root:root "${foreign_git}/.git"
if pristine "${foreign_git}"; then
    fail "a .git the projects user's git refuses read as pristine -- its history was never read"
else
    pass "a .git the projects user's git refuses makes a tree non-pristine"
fi

# A committed repository whose branch reference the projects user cannot read: `git rev-parse HEAD` fails for it as it
# does for an unborn branch. The predicate reads the object store rather than the references, so these are regression
# rows for a reading that never consults a reference. The reference is sealed by mode, which a root run reads
# through, so the fixture is asserted as the projects user.
mk_committed() {  # mk_committed <dir> : mk_fresh with the README committed
    mk_fresh "$1"
    git -C "$1" add README.md
    git -C "$1" -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false commit -qm first
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "$1"
}
sealed_ref_case() {  # sealed_ref_case <dir> <ref-file> <what> : <ref-file> made 000 must leave <dir> not pristine
    chmod 000 "$2"
    if runuser -u "${PROJECTS_USER}" -- test -r "$2"; then
        fail "fixture: the projects user still reads $2 -- the ${3} case proves nothing"
    elif pristine "$1"; then
        fail "a repository whose ${3} the projects user cannot read read as pristine -- its commit was never seen"
    else
        pass "a repository whose ${3} the projects user cannot read is not pristine"
    fi
}
loose_ref="${work}/loose-ref"; mk_committed "${loose_ref}"
sealed_ref_case "${loose_ref}" "${loose_ref}/.git/$(git -C "${loose_ref}" symbolic-ref HEAD)" "loose branch reference"
packed_ref="${work}/packed-ref"; mk_committed "${packed_ref}"
git -C "${packed_ref}" pack-refs --all
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${packed_ref}"
sealed_ref_case "${packed_ref}" "${packed_ref}/.git/packed-refs" "packed-refs file"

# The history half reads the object store, because a count of the commits the references reach reads 0 over a commit
# no listable reference names. Each fixture here holds such a commit, and asserts first that the count reads 0
# and the commit is there, which is the state a reference-based proof accepted.
unreferenced_case() {  # unreferenced_case <dir> <what> : <dir> holds a commit `rev-list --all` does not count
    if pristine "$1"; then
        fail "a repository holding ${2} read as pristine -- its history would be shared unasked"
    else
        pass "a repository holding ${2} is not pristine"
    fi
}
delete_branch() {  # delete_branch <dir> : point HEAD at an unborn branch and delete the one that held the commit
    local held_branch
    held_branch="$(git -C "$1" symbolic-ref HEAD)"
    git -C "$1" symbolic-ref HEAD refs/heads/unborn
    git -C "$1" update-ref -d "${held_branch}"
}
deleted_branch="${work}/deleted-branch"; mk_committed "${deleted_branch}"
saved_commit="$(git -C "${deleted_branch}" rev-parse HEAD)"
delete_branch "${deleted_branch}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${deleted_branch}"
if [[ "$(git -C "${deleted_branch}" rev-list --all --count)" == 0 \
        && "$(git -C "${deleted_branch}" cat-file -t "${saved_commit}")" == commit ]]; then
    unreferenced_case "${deleted_branch}" "a commit whose branch was deleted"
else
    fail "fixture: the deleted-branch repository does not hold an uncounted commit -- the case proves nothing"
fi

packed_object="${work}/packed-object"; mk_committed "${packed_object}"
git -C "${packed_object}" repack -q -a -d
delete_branch "${packed_object}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${packed_object}"
loose_objects="$(find "${packed_object}/.git/objects" -path "${packed_object}/.git/objects/pack" -prune \
                     -o -path "${packed_object}/.git/objects/info" -prune -o ! -type d -print)"
packs=("${packed_object}"/.git/objects/pack/*.pack)
if [[ -z "${loose_objects}" && -f "${packs[0]}" && "$(git -C "${packed_object}" rev-list --all --count)" == 0 ]]; then
    unreferenced_case "${packed_object}" "a commit in a pack, with no loose object"
else
    fail "fixture: the packed repository kept a loose object or has no pack -- the case proves nothing"
fi

alternate="${work}/alternate"; mk_fresh "${alternate}"
printf '%s\n' "${deleted_branch}/.git/objects" > "${alternate}/.git/objects/info/alternates"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${alternate}/.git/objects/info/alternates"
if [[ "$(git -C "${alternate}" rev-list --all --count)" == 0 ]]; then
    unreferenced_case "${alternate}" "an alternates entry naming another store"
else
    fail "fixture: the alternates repository counts a commit -- the case proves nothing"
fi

# A store the walk cannot read is not an empty one: an object directory the projects user cannot list must fail the walk
# closed. A fresh store does not hold such a directory, so the old proof passed this case too; it pins the fail
# direction.
sealed_store="${work}/sealed-store"; mk_fresh "${sealed_store}"
mkdir "${sealed_store}/.git/objects/ab"; chown root:root "${sealed_store}/.git/objects/ab"
chmod 0111 "${sealed_store}/.git/objects/ab"
if runuser -u "${PROJECTS_USER}" -- ls "${sealed_store}/.git/objects/ab" >/dev/null 2>&1; then
    fail "fixture: the projects user still lists ${sealed_store}/.git/objects/ab -- the case proves nothing"
elif pristine "${sealed_store}"; then
    fail "a repository whose object store the projects user cannot read read as pristine"
else
    pass "a repository whose object store the projects user cannot read is not pristine"
fi

# ── find_sealed_setgid_directories ────────────────────────────────────────────────────────────────────────
# The claim's Review block reports a setgid bit on an owner-only directory from this scan, so a walk that cannot start
# must not read as a tree with no such directory: on a root the projects user cannot list, the scan returns 1
# and does not list a path, and the claim says the scan was not made. The control is the rebuilt fresh tree,
# which the scan reads and finds nothing in. It runs with no exclusions, and the registry the sourced CLI resolves is
# an empty fixture, so the projects user's own is not read.
section "find_sealed_setgid_directories: a scan it cannot make is reported, not read as clean (unit)"
sealed_setgid_allowlist="${work}/sg-allowed-projects"; : > "${sealed_setgid_allowlist}"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${sealed_setgid_allowlist}"
sealed_setgid_probe() {  # sealed_setgid_probe <dir> : the scan's output, then rc=<its status>
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- env AI_TOOLS_ALLOWLIST="${sealed_setgid_allowlist}" bash -c \
        'cli="$1"; dir="$2"; set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         # The scan prints each path NUL-terminated; each is shown on a line of its own, then the status. The sourced
         # CLI sets errexit, so the status is captured beside the call.
         while IFS= read -r -d "" path; do printf "%s\n" "${path}"; done \
             < <(rc=0; find_sealed_setgid_directories "${dir}" || rc=$?; printf "rc=%s\0" "${rc}")' _ "${CLI}" "$1"
}
sealed_setgid_result="$(sealed_setgid_probe "${control}")" || true
if [[ "${sealed_setgid_result}" == "rc=0" ]]; then
    pass "control: the scan reads the fresh tree and lists no directory"
else
    fail "control: the scan over the fresh tree printed '${sealed_setgid_result}' (want rc=0) -- the case below proves nothing"
fi
sealed_setgid_result="$(sealed_setgid_probe "${unlistable_project}")" || true
if [[ "${sealed_setgid_result}" == "rc=1" ]]; then
    pass "a root the projects user cannot list is a scan not made: status 1, no path listed"
else
    fail "the scan over a root the projects user cannot list printed '${sealed_setgid_result}' (want rc=1)"
fi
# A walk that starts and cannot read a directory inside the tree: a sealed setgid directory held by root in a third
# group, which find lists from its parent and cannot enter. The scan keeps the path it reached and returns 2.
third_group=""
for candidate_group in tty users; do
    if getent group "${candidate_group}" >/dev/null 2>&1 && [[ "${candidate_group}" != "${PROJECTS_GROUP}" ]]; then
        third_group="${candidate_group}"; break
    fi
done
if [[ -n "${third_group}" ]]; then
    incomplete="${work}/incomplete-scan"; mk_fresh "${incomplete}"
    mkdir "${incomplete}/sealed"; chown "root:${third_group}" "${incomplete}/sealed"; chmod 2700 "${incomplete}/sealed"
    if runuser -u "${PROJECTS_USER}" -- test -r "${incomplete}/sealed"; then
        fail "fixture: the projects user still reads ${incomplete}/sealed -- the case proves nothing"
    else
        sealed_setgid_result="$(sealed_setgid_probe "${incomplete}")" || true
        if [[ "${sealed_setgid_result}" == "${incomplete}/sealed"$'\n'"rc=2" ]]; then
            pass "a directory the walk cannot read is an incomplete scan: status 2, the path it reached listed"
        else
            fail "the scan over a tree with a directory it cannot read printed '${sealed_setgid_result}' (want the path, then rc=2)"
        fi
    fi
else
    skip "find_sealed_setgid_directories over a directory it cannot read" "neither tty nor users is a group here apart from the projects group"
fi

# ── read_project_state ────────────────────────────────────────────────────────────────────────────
# The claim decides its .git and core.filemode steps from read_project_state, read as the projects user. A .git present
# at the root that git does not open as the project's own repository, or one the projects user cannot list and enter,
# must read unknown: git walks past a .git it cannot read to an enclosing repository and reads that one's filemode,
# and a .git symlink into a closed directory is not a directory to `test -d`. Each case has a control the same reading
# answers, and a worktree checkout, whose gitfile .git names a git directory elsewhere, keeps its filemode reading.
section "read_project_state: a .git the projects user cannot read as the project's own reads unknown (unit)"
project_state_work="${TESTDIR}/project-state"
project_state_list="${project_state_work}/allowed-projects"
project_state_gitconfig="${project_state_work}/gitconfig"
mkdir -p "${project_state_work}"; : > "${project_state_list}"; : > "${project_state_gitconfig}"
project_state_field() {  # project_state_field <dir> <token> : one of the seven tokens read_project_state prints for <dir>
    local printed position
    local -a tokens=()
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    printed="$(runuser -u "${PROJECTS_USER}" -- env AI_TOOLS_ALLOWLIST="${project_state_list}" \
            AI_TOOLS_GITCONFIG="${project_state_gitconfig}" bash -c \
        'cli="$1"; dir="$2"; set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         read_project_state "${dir}"' _ "${CLI}" "$1")" || printed=""
    read -r -a tokens <<< "${printed}" || true
    case "$2" in
        listed) position=0 ;; safedir) position=1 ;; filemode) position=2 ;; owngap) position=3 ;;
        acl) position=4 ;; labelled) position=5 ;; git) position=6 ;;
    esac
    printf '%s' "${tokens[position]:-}"
}
project_state_expect() {  # project_state_expect <dir> <token> <want> <what>
    local got; got="$(project_state_field "$1" "$2")"
    if [[ "${got}" == "$3" ]]; then
        pass "${4}: ${2} reads ${3}"
    else
        fail "${4}: ${2} read '${got}' (want ${3})"
    fi
}

# An inner project inside a repository the projects user owns. The outer repository's filemode is true and each inner
# project's is false, so a read of the enclosing repository shows as the wrong token.
outer="${project_state_work}/outer"
git init -q "${outer}"; git -C "${outer}" config core.filemode true
for inner in open-inner sealed-inner; do
    git init -q "${outer}/${inner}"; git -C "${outer}/${inner}" config core.filemode false
done
mkdir -p "${outer}/no-git-inner"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${project_state_work}"
chown -R root:root "${outer}/sealed-inner/.git"; chmod 0700 "${outer}/sealed-inner/.git"
project_state_expect "${outer}/open-inner" filemode false "control: an inner project with its own readable .git"
# A subdirectory without a .git reads the enclosing repository's toplevel, which is not its own: no filemode reading,
# so the claim does not pin core.filemode in the outer repository.
project_state_expect "${outer}/no-git-inner" filemode na "a subdirectory of an enclosing repository with no .git of its own"
if runuser -u "${PROJECTS_USER}" -- test -x "${outer}/sealed-inner/.git"; then
    fail "fixture: the projects user still enters ${outer}/sealed-inner/.git -- the case proves nothing"
else
    project_state_expect "${outer}/sealed-inner" filemode unknown "an inner project whose .git the projects user cannot read"
fi

# A .git symlink into a closed directory, beside an unnormalized real .git directory as the control.
if command -v getfacl >/dev/null 2>&1; then
    plain="${project_state_work}/plain"; git init -q "${plain}"
    closed="${project_state_work}/closed"; mkdir -p "${closed}"; git init -q --bare "${closed}/repo.git"
    linked="${project_state_work}/linked-git"; mkdir -p "${linked}"; ln -s "${closed}/repo.git" "${linked}/.git"
    chown -R -h "${PROJECTS_USER}:${PROJECTS_GROUP}" "${plain}" "${linked}"
    chown root:root "${closed}"; chmod 0700 "${closed}"
    project_state_expect "${plain}" git true "control: an unnormalized .git directory"
    if runuser -u "${PROJECTS_USER}" -- test -e "${linked}/.git"; then
        fail "fixture: the projects user still resolves ${linked}/.git -- the case proves nothing"
    else
        project_state_expect "${linked}" git unknown "a .git symlink into a directory the projects user cannot enter"
    fi
else
    skip "read_project_state over a .git symlink into a closed directory" "getfacl is unavailable, so git_gap reads no gap"
fi

# A worktree checkout: its .git is a gitfile naming a git directory under the main repository, and its toplevel is
# the checkout itself, so the identity check keeps its filemode reading.
main="${project_state_work}/main"; git init -q "${main}"
git -C "${main}" -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false commit -qm first --allow-empty
git -C "${main}" worktree add -q "${project_state_work}/worktree"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${main}" "${project_state_work}/worktree"
project_state_expect "${project_state_work}/worktree" filemode true "a worktree checkout of the projects user's repository"

# ── allowlist_exclusions ──────────────────────────────────────────────────────────────────────
# The read-only scans a claim's owner-side read runs (acl_drift_scan, label_drift_scan, find_sealed_setgid_directories)
# prune every '!' exclusion this reader lists from their walk, and it reads the registry through the shared allowlist
# grammar: an exclusion line carrying an end-of-line comment or quotes names the same path here as in the launch
# wrapper, so an excluded path is neither reported as drift nor offered to the repair walk. Only the exclusions are
# printed, without their '!', and a commented-out line is not one.
section "allowlist_exclusions: the excluded paths the claim-time scans prune (unit)"

excl_work="${TESTDIR}/exclusions"
excl_list="${excl_work}/allowed-projects"
mkdir -p "${excl_work}"
printf '%s\n' "/p" "!/p/plain" "!/p/vendor   # excluded" '!"/p/with space"' "# !/p/commented-out" \
    > "${excl_list}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${excl_work}"
# The CLI reads AI_TOOLS_ALLOWLIST when sourced; runuser resets the environment, so it is set inside.
# shellcheck disable=SC2016  # the $1 is for the inner `bash -c`, not this shell -- do not expand here
excl_got="$(runuser -u "${PROJECTS_USER}" -- env AI_TOOLS_ALLOWLIST="${excl_list}" bash -c \
    'source "$1" >/dev/null 2>&1 || exit 99; allowlist_exclusions' _ "${CLI}" | sort | tr '\n' '|')"
excl_want="$(printf '%s\n' "/p/plain" "/p/vendor" "/p/with space" | sort | tr '\n' '|')"
if [[ "${excl_got}" == "${excl_want}" ]]; then
    pass "allowlist_exclusions prints each '!' entry read through the shared grammar (comment, quotes)"
else
    fail "allowlist_exclusions printed '${excl_got}' (want '${excl_want}')"
fi

# ── label_drift_scan ──────────────────────────────────────────────────────────────────────────
# The re-claim's SELinux half walks the tree and reads one non-recursive dry run of the relabel the claim performs
# over the walked paths, so restorecon is stubbed with a canned transcript and the scan is judged on what it keeps.
# The stub records its arguments each followed by a space, not as "$*", which joins them with the CLI's IFS (a newline):
# the scan runs unprivileged and reports, so a stub that saw no `-n` would mean a claim that relabels while it is still
# asking, and one that saw `-R` would mean a batch whose records no longer belong to the listed paths alone. Kept:
# a type difference, and a path holding " from " and " to " with an MLS range in its context. Dropped: a difference
# in the SELinux user alone, an owner-only file, and a path under a '!' line. A line other than a relabel record makes
# the scan incomplete (return 1, with a detail), and the drift it did read is still reported.
section "label_drift_scan: the paths a re-claim asks to relabel (unit)"

ld_work="${TESTDIR}/label-drift"
ld_tree="${ld_work}/p"
mkdir -p "${ld_tree}/excl" "${ld_work}/scan"
for ld_name in moved useronly "name from a to b" excl/x; do
    : > "${ld_tree}/${ld_name}"; chmod 0640 "${ld_tree}/${ld_name}"
done
: > "${ld_tree}/private"; chmod 0600 "${ld_tree}/private"
printf '%s\n' "${ld_tree}" "!${ld_tree}/excl" > "${ld_work}/allowed-projects"
printf 'Would relabel %s from %s to %s\n' \
    "${ld_tree}/moved" unconfined_u:object_r:user_home_t:s0 system_u:object_r:ai_tools_project_t:s0 \
    "${ld_tree}/useronly" unconfined_u:object_r:ai_tools_project_t:s0 system_u:object_r:ai_tools_project_t:s0 \
    "${ld_tree}/private" unconfined_u:object_r:user_home_t:s0 system_u:object_r:ai_tools_project_t:s0 \
    "${ld_tree}/excl/x" unconfined_u:object_r:user_home_t:s0 system_u:object_r:ai_tools_project_t:s0 \
    "${ld_tree}/name from a to b" system_u:object_r:container_file_t:s0:c1,c2 system_u:object_r:ai_tools_project_t:s0 \
    > "${ld_work}/transcript"
{ cat "${ld_work}/transcript"; printf 'restorecon: a line that is not a relabel record\n'; } > "${ld_work}/transcript-bad"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ld_work}"

# ld_run <transcript>: source the CLI as the projects user, load the claim's libraries, stub restorecon, run the scan,
# and print each kept path with its types, then the scan's status and detail.
ld_run() {
    # shellcheck disable=SC2016  # the $1..$4 are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- env AI_TOOLS_ALLOWLIST="${ld_work}/allowed-projects" bash -c \
        'cli="$1"; transcript="$2"; tree="$3"; work="$4"; set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         declare -F claim_load_libraries >/dev/null || exit 98
         claim_load_libraries >/dev/null 2>&1 || exit 97
         # The claim hands the scan the registry'"'"'s exclusions; the fixture registry holds the one under the tree.
         mapfile -t SCAN_EXCLUSIONS < <(allowlist_exclusions)
         restorecon() { printf "%s " "$@" > "${transcript}.args"; cat "${transcript}"; }
         declare -a paths=(); declare -A types=(); detail=""; rc=0
         label_drift_scan "${tree}" "${work}" paths types detail || rc=$?
         for p in "${paths[@]}"; do printf "%s\t%s\n" "${p}" "${types[${p}]}"; done
         printf "rc=%s detail=%s\n" "${rc}" "${detail}"' _ "${CLI}" "$1" "${ld_tree}" "${ld_work}/scan"
}

ld_rc=0
ld_got="$(ld_run "${ld_work}/transcript")" || ld_rc=$?
ld_want="$(printf '%s\t%s\n' "${ld_tree}/moved" "user_home_t -> ai_tools_project_t" \
    "${ld_tree}/name from a to b" "container_file_t -> ai_tools_project_t"; printf 'rc=0 detail=\n')"
if [[ "${ld_rc}" -eq 98 || "${ld_rc}" -eq 97 ]]; then
    skip "label_drift_scan" "the installed CLI predates the per-path checks"
elif [[ "${ld_rc}" -ne 0 ]]; then
    fail "label_drift_scan could not be driven (exit ${ld_rc})"
else
    ld_args=" $(cat "${ld_work}/transcript.args" 2>/dev/null) "
    if [[ "${ld_args}" == *" -n "* && "${ld_args}" == *" -F "* && "${ld_args}" == *" -0 "* \
            && "${ld_args}" != *" -R "* ]]; then
        pass "label_drift_scan asks for a forced, non-recursive dry run over a NUL list"
    else
        fail "label_drift_scan called restorecon with '${ld_args}'"
    fi
    if [[ "${ld_got}" == "${ld_want}" ]]; then
        pass "label_drift_scan keeps type differences and drops user-only, owner-only and excluded paths"
    else
        fail "label_drift_scan printed '$(tr '\t\n' '>|' <<<"${ld_got}")' (want '$(tr '\t\n' '>|' <<<"${ld_want}")')"
    fi
    ld_got="$(ld_run "${ld_work}/transcript-bad")" || true
    if [[ "${ld_got}" == *"${ld_tree}/moved"* && "${ld_got}" == *"rc=1 detail="?* ]]; then
        pass "a line that is not a relabel record makes the scan incomplete, and its drift is still reported"
    else
        fail "label_drift_scan over a transcript with a stray line printed '$(tr '\t\n' '>|' <<<"${ld_got}")'"
    fi
fi

# ── drift_walk_read ───────────────────────────────────────────────────────────────────────────
# The reader both scans take their walk through orders the capture in the C locale, so the rows a claim writes
# do not follow the filesystem's entry order; the capture here is written out of order on purpose, since a `find`
# over the fixture would be in whatever order this host's filesystem returns.
section "drift_walk_read: a walk's capture is read in byte order (unit)"

dw_work="${TESTDIR}/walk-read"
mkdir -p "${dw_work}"
printf '%s\0' "/p/n b" "/p/m" $'/p/a\nb' "/p/M" > "${dw_work}/capture"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${dw_work}"
# shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell
dw_got="$(runuser -u "${PROJECTS_USER}" -- bash -c \
    'cli="$1"; capture="$2"; set --
     source "${cli}" >/dev/null 2>&1 || exit 99
     declare -F drift_walk_read >/dev/null || exit 98
     declare -a paths=()
     drift_walk_read "${capture}" paths || exit 97
     printf "%s|" "${paths[@]}"' _ "${CLI}" "${dw_work}/capture" 2>/dev/null)" || dw_rc=$?
dw_want="$(printf '%s|' "/p/M" $'/p/a\nb' "/p/m" "/p/n b")"
if (( ${dw_rc:-0} == 99 || ${dw_rc:-0} == 98 )); then
    skip "drift_walk_read" "the installed CLI predates the shared walk reader"
elif (( ${dw_rc:-0} != 0 )); then
    fail "drift_walk_read could not be driven (exit ${dw_rc})"
elif [[ "${dw_got}" == "${dw_want}" ]]; then
    pass "drift_walk_read orders an unsorted capture by byte, a line feed in a name kept"
else
    fail "drift_walk_read printed '$(tr '\n' '>' <<<"${dw_got}")', want '$(tr '\n' '>' <<<"${dw_want}")'"
fi

# ── claim_verify_label / claim_verify_group ───────────────────────────────────────────────────
# The checks after the Apply block, driven through the sourced CLI with restorecon a stub: a path removed
# before the check reads gone, a batch that fails reads the paths still present unverified and the ones now absent gone
# -- never fixed -- and a clean batch reads fixed. The group side reads a moved-in file not fixed and a removed one
# gone.
section "claim_verify_label / claim_verify_group: the checks after the Apply block (unit)"

cv_work="${TESTDIR}/verify"
mkdir -p "${cv_work}/scratch"
: > "${cv_work}/present"; chmod 0640 "${cv_work}/present"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cv_work}"

# cv_run <restorecon-status>: print the label outcomes, then the group outcomes, for the present path and a path
# that does not exist. The CLI resolves OWNER_USER from `id -un` at its top level and makes it readonly, so the inner
# shell runs as the fixture's owner and asserts the resolved owner rather than assigning it.
cv_run() {
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- bash -c \
        'cli="$1"; work="$2"; status="$3"; user="$4"; set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         declare -F claim_verify_label >/dev/null || exit 98
         claim_load_libraries >/dev/null 2>&1 || exit 97
         [[ "${OWNER_USER}" == "${user}" ]] \
             || { echo "OWNER_USER resolved to ${OWNER_USER}, not ${user}" >&2; exit 96; }
         CLAIM_WORK="${work}/scratch"
         restorecon() { return "${status}"; }
         declare -a paths=("${work}/present" "${work}/absent") label=() group=() details=()
         claim_verify_label paths label
         claim_verify_group paths group details
         printf "%s " "${label[@]}"; printf "| "; printf "%s " "${group[@]}"' \
        _ "${CLI}" "${cv_work}" "$1" "${PROJECTS_USER}" 2> "${cv_work}/stderr"
}

cv_is() {  # cv_is <what> <restorecon-status> <want>
    local got rc=0
    got="$(cv_run "$2")" || rc=$?
    if (( rc == 98 || rc == 97 )); then
        skip "claim_verify: $1" "the installed CLI predates the per-path checks"
    elif (( rc != 0 )); then
        # The inner shell's stderr names what stopped it; its last lines ride the result line.
        fail "claim_verify: $1 could not be driven (exit ${rc}): $(tail -n 3 "${cv_work}/stderr" 2>/dev/null | tr '\n' '|')"
    elif [[ "${got}" == "$3" ]]; then
        pass "claim_verify: $1 -> ${got}"
    else
        fail "claim_verify: $1 -> '${got}', want '$3'"
    fi
}
cv_is "a clean batch" 0 "fixed gone | not-fixed gone "
cv_is "a batch that exits 1" 1 "unverified gone | not-fixed gone "

# ── projects inspect: the owner-side read ────────────────────────────────────────────────────
# The claim reads a project's tree by running the CLI again as the tree's owner, `projects inspect`, and parsing
# the record stream it prints, so each end is driven alone here. The writer is cmd_project_inspect over fixture trees,
# sourced as the projects user, the owner of each fixture: every state token on every run, `unknown` and a scan not made
# over a root the reader cannot enter, the drift records capped at CLAIM_SCAN_CAP + 1 with a name holding a tab
# and a line feed decoded whole, an excluded subtree pruned from the exclusion record its stdin carries,
# and the refusals that make the claim read the tree as not read, and a sealed setgid name holding a line feed as one
# record. The parser is claim_read_owner_inspection and claim_read_owner_verification over fixture streams, the child
# stubbed: a complete stream fills the arrays, and a missing state token, a missing scan the claim asked for, a second
# record for one state token or scan kind, a record that does not decode and a non-zero exit each yield the failed-read
# verdict, beside an unlisted claim that does not ask for the group scan as the control; a verify stream missing one
# path reads that path unverified alone and keeps the owner's reading of a group path; and the listing shows the owner's
# readings and keeps a check not made.
section "projects inspect: the owner-side read's record stream, each end on its own (unit)"

in_work="${TESTDIR}/inspect"
mkdir -p "${in_work}"
# inspect_run <dir> <stdin-file> [<option>...]: run cmd_project_inspect over <dir> as the projects user and print each
# record decoded, its fields %q-quoted and joined by `|`, then rc=<the command's status>.
inspect_run() {
    local dir="$1" input="$2"; shift 2
    # shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
    runuser -u "${PROJECTS_USER}" -- bash -c \
        'cli="$1"; dir="$2"; input="$3"; shift 3; options=("$@"); set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         declare -F cmd_project_inspect >/dev/null || exit 98
         # The decoder this shell reads the stream with; the command loads its own copy in the subshell it runs in.
         claim_load_libraries >/dev/null 2>&1 || exit 97
         # The EXIT trap the work directory sets names a function defined past the sourced-guard.
         remove_run_files() { rm -rf -- "${CLAIM_WORK}"; }
         rc=0
         stream="$( ( cmd_project_inspect "${options[@]}" -- "${dir}" ) < "${input}" 2>/dev/null )" || rc=$?
         while IFS= read -r line; do
             [[ -n "${line}" ]] || continue
             inspect_parse_record "${line}" fields || { echo "UNDECODED"; continue; }
             out=""; for f in "${fields[@]}"; do out+="$(printf "%q" "${f}")|"; done; printf "%s\n" "${out}"
         done <<< "${stream}"
         printf "rc=%s\n" "${rc}"' _ "${CLI}" "${dir}" "${input}" "$@"
}
# inspect_has <output> <line> / inspect_count <output> <prefix>: a whole decoded record, and how many begin <prefix>.
inspect_has()   { grep -qxF -- "$2" <<< "$1"; }
inspect_count() { grep -cF -- "$2" <<< "$1" || true; }
: > "${in_work}/empty.in"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}"

in_control="${in_work}/control"; mk_fresh "${in_control}"
in_out="$(inspect_run "${in_control}" "${in_work}/empty.in")" || true
if [[ "${in_out}" == *"rc=98"* || "${in_out}" == *"rc=99"* ]]; then
    skip "projects inspect" "the installed CLI predates the owner-side read"
else
    in_tokens=0
    for in_token in filemode git owngap acl labelled pristine root-mode; do
        [[ "$(inspect_count "${in_out}" "state|${in_token}|")" == 1 ]] && in_tokens=$(( in_tokens + 1 ))
    done
    if (( in_tokens == 7 )) && inspect_has "${in_out}" "state|pristine|true|" \
            && inspect_has "${in_out}" "scan|sealed-setgid|complete|''|" && inspect_has "${in_out}" "rc=0"; then
        pass "control: a fresh tree yields each state token once, pristine, and a complete sealed-setgid scan"
    else
        fail "control: projects inspect over a fresh tree printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi

    # A root the reader cannot enter: the readings it cannot make are records, and the run still exits 0.
    in_closed="${in_work}/closed"; mk_fresh "${in_closed}"; chown root:root "${in_closed}"; chmod 0700 "${in_closed}"
    in_out="$(inspect_run "${in_closed}" "${in_work}/empty.in")" || true
    if inspect_has "${in_out}" "state|filemode|unknown|" && inspect_has "${in_out}" "state|git|unknown|" \
            && inspect_has "${in_out}" "state|pristine|false|" \
            && inspect_has "${in_out}" "scan|sealed-setgid|not-made|''|" && inspect_has "${in_out}" "rc=0"; then
        pass "a root the reader cannot enter reads filemode and git unknown and the scan not made, exit 0"
    else
        fail "projects inspect over a closed root printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi

    # The count of the paths the claim leaves holding permissions for others is read over every path the walk leaves,
    # ahead of the cap the masked-entry records take: one such file beside a left file without them and a plain file,
    # then 202 such files, more than the cap writes records for.
    in_left="${in_work}/left"; in_many="${in_work}/left-many"
    mkdir -p "${in_left}" "${in_many}"
    printf 'x\n' > "${in_left}/left-o"; printf 'x\n' > "${in_left}/left-no-o"; printf 'x\n' > "${in_left}/plain"
    for (( in_i = 0; in_i < 202; in_i++ )); do printf 'x\n' > "${in_many}/f${in_i}"; done
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_left}" "${in_many}"; chmod 0750 "${in_left}" "${in_many}"
    chmod 0644 "${in_left}/left-o" "${in_left}/plain" "${in_many}"/f*; chmod 0640 "${in_left}/left-no-o"
    setfacl -n -m "u:65533:rw-,m::r--" "${in_left}/left-o" "${in_left}/left-no-o" "${in_many}"/f*
    in_out="$(inspect_run "${in_left}" "${in_work}/empty.in")" || true
    if inspect_has "${in_out}" "left-paths|2|0|1|" && [[ "$(inspect_count "${in_out}" "masked-entry|")" == 2 ]]; then
        pass "of two left files, the one holding permissions for others is counted, and both are listed"
    else
        fail "projects inspect over a left file with permissions for others printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi
    in_out="$(inspect_run "${in_many}" "${in_work}/empty.in")" || true
    if inspect_has "${in_out}" "left-paths|202|0|202|" && [[ "$(inspect_count "${in_out}" "masked-entry|")" == 201 ]]; then
        pass "202 such files are counted whole, past the 201 records the cap writes"
    else
        fail "projects inspect over 202 left files printed totals '$(grep '^left-paths' <<<"${in_out}")' and $(inspect_count "${in_out}" "masked-entry|") records"
    fi

    # From a working directory the reader cannot enter, the one `sudo -u <owner>` hands the read when the invoker stands
    # in its own home: GNU find exits 1 when it cannot return to that directory, so a read that walked from it would
    # report a complete scan as incomplete.
    in_out="$( cd "${in_closed}" && inspect_run "${in_control}" "${in_work}/empty.in")" || true
    if inspect_has "${in_out}" "scan|sealed-setgid|complete|''|" && inspect_has "${in_out}" "rc=0"; then
        pass "from a working directory the reader cannot enter, the sealed-setgid scan still completes"
    else
        fail "projects inspect from a closed working directory printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi

    # Drift past the cap: CLAIM_SCAN_CAP + 3 shared-looking files outside the sandbox group, under a root in it, beside
    # a name holding a tab and a line feed and an excluded subtree. The writer stops at CLAIM_SCAN_CAP + 1 records,
    # and the excluded file does not reach a record.
    in_drift="${in_work}/drift"; mkdir -p "${in_drift}/excl"
    : > "${in_drift}/"$'a\tb\nc'; : > "${in_drift}/excl/kept-out"
    for in_i in $(seq 1 203); do : > "${in_drift}/f${in_i}"; done
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_drift}"; chmod 0664 "${in_drift}"/f* "${in_drift}/"$'a\tb\nc'
    chmod 0775 "${in_drift}/excl"; chmod 0664 "${in_drift}/excl/kept-out"
    chgrp "${SANDBOX_GROUP}" "${in_drift}"; chmod 2770 "${in_drift}"
    # The exclusion record, in the framing the claim writes: the path's fields encoded, one tab between them.
    printf 'exclude\t%s\n' "${in_drift}/excl" > "${in_work}/drift.in"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}/drift.in"
    in_out="$(inspect_run "${in_drift}" "${in_work}/drift.in" --scan-group)" || true
    in_tab="$(printf '%q' "${in_drift}/"$'a\tb\nc')"
    if [[ "$(inspect_count "${in_out}" "group-drift|")" == 201 ]] \
            && grep -qF -- "group-drift|${in_tab}|" <<< "${in_out}" \
            && ! grep -qF -- "kept-out" <<< "${in_out}" && inspect_has "${in_out}" "scan|group|complete|''|"; then
        pass "the group drift stops at CLAIM_SCAN_CAP + 1 records, a tab and a line feed in a name kept, the exclusion pruned"
    else
        fail "projects inspect --scan-group printed $(inspect_count "${in_out}" "group-drift|") drift records: '$(grep -v '^group-drift' <<<"${in_out}" | tr '\n' '~')'"
    fi
    in_out="$(inspect_run "${in_drift}" "${in_work}/empty.in")" || true
    if [[ "$(inspect_count "${in_out}" "group-drift|")" == 0 ]] && ! inspect_has "${in_out}" "scan|group|complete|''|"; then
        pass "without --scan-group the group scan is not run and no scan record is written for it"
    else
        fail "projects inspect without --scan-group printed '$(grep -v '^group-drift' <<<"${in_out}" | tr '\n' '~')'"
    fi

    # `.git` in the group scan: a directory of that name is pruned, the `--with-git` pass's, while a worktree's `.git`
    # pointer file is a path the walk grants, so one with a foreign group is drift the repair reaches, under the default
    # skip list too, which prunes `.git` as a directory only. The project's own `.git` and a nested one each hold
    # a foreign-group file, a file moved in beside them is the control that the scan reached the tree, and a moved-in
    # `node_modules` directory is the control that a skip-listed directory still reads as one.
    in_gitdrift="${in_work}/git-drift"
    mkdir -p "${in_gitdrift}/.git" "${in_gitdrift}/sub/.git" "${in_gitdrift}/wt" "${in_gitdrift}/deps/node_modules"
    : > "${in_gitdrift}/.git/HEAD"; : > "${in_gitdrift}/sub/.git/HEAD"; : > "${in_gitdrift}/moved.txt"
    printf 'gitdir: /elsewhere/.git/worktrees/wt\n' > "${in_gitdrift}/wt/.git"
    chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_gitdrift}"
    chmod 0664 "${in_gitdrift}/.git/HEAD" "${in_gitdrift}/sub/.git/HEAD" "${in_gitdrift}/moved.txt" "${in_gitdrift}/wt/.git"
    chmod 0775 "${in_gitdrift}/deps/node_modules"
    chgrp "${SANDBOX_GROUP}" "${in_gitdrift}" "${in_gitdrift}/sub" "${in_gitdrift}/wt" "${in_gitdrift}/deps"
    chmod 2770 "${in_gitdrift}" "${in_gitdrift}/sub" "${in_gitdrift}/wt" "${in_gitdrift}/deps"
    in_out="$(inspect_run "${in_gitdrift}" "${in_work}/empty.in" --scan-group)" || true
    if grep -qF -- "group-drift|${in_gitdrift}/moved.txt|" <<< "${in_out}"; then
        pass "control: the group scan lists the moved-in file beside the .git paths"
    else
        fail "control: the group scan did not list the moved-in file -- the case below is not evidence: '$(tr '\n' '~' <<<"${in_out}")'"
    fi
    if grep -qF -- "group-drift|${in_gitdrift}/wt/.git|" <<< "${in_out}" \
            && ! grep -qF -- "/.git/HEAD|" <<< "${in_out}" && inspect_has "${in_out}" "scan|group|complete|''|"; then
        pass "the group scan lists a worktree's foreign-group .git pointer file, and nothing under a .git directory"
    else
        fail "the group scan's .git paths: '$(grep '^group-drift' <<<"${in_out}" | tr '\n' '~')'"
    fi
    if grep -qF -- "|skip-listed|" \
            <<<"$(grep -F -- "group-drift|${in_gitdrift}/deps/node_modules|" <<< "${in_out}")"; then
        pass "control: a moved-in node_modules directory reads skip-listed"
    else
        fail "control: the node_modules directory's record is not skip-listed -- the case below is not evidence: '$(grep '^group-drift' <<<"${in_out}" | tr '\n' '~')'"
    fi
    if grep -qF -- "|reachable|" <<<"$(grep -F -- "group-drift|${in_gitdrift}/wt/.git|" <<< "${in_out}")"; then
        pass "the .git pointer file reads reachable, so the claim asks about its repair"
    else
        fail "the .git pointer file's record: '$(grep -F -- "${in_gitdrift}/wt/.git|" <<<"${in_out}" | tr '\n' '~')'"
    fi

    # The entries an earlier claim wrote: a claimed tree (the sandbox group, setgid, the default ACL in place) holding
    # one file whose named entries are rw-, the one record; beside it the same entries on a file the walk does not reach
    # -- under the skip list, under an owner-only directory, under an excluded subtree, a secret-named one
    # under a fixture patterns file, and one under a parent whose name holds a line feed -- a file under a glob
    # exclusion whose text starts outside the project root, which the registry's covering match reads as covering it,
    # a file the sandbox account holds, whose ACL that account sets itself, and a file carrying the walk's own entries,
    # rwx under a rw- mask, none of them a record. The drift tree of the cap case, whose root does not carry a default
    # ACL, is the control that the scan runs only where the ACL step is in place.
    in_out="$(inspect_run "${in_drift}" "${in_work}/drift.in" --scan-group)" || true
    if inspect_has "${in_out}" "state|acl|true|" && ! grep -q '^scan|narrow-acl-entries|' <<< "${in_out}"; then
        pass "control: with the ACL step pending the entries scan is not run"
    else
        fail "projects inspect ran the entries scan over a tree whose ACL step is pending"
    fi
    in_entries="${in_work}/entries"
    mkdir -p "${in_entries}/node_modules/pkg" "${in_entries}/private" "${in_entries}/excl" "${in_entries}/globbed" \
        "${in_entries}/"$'odd\npart'
    in_entry_files=(narrow walked node_modules/pkg/narrow private/narrow excl/narrow deploy.pem agent-owned
        globbed/narrow $'odd\npart/key.pem')
    for in_name in "${in_entry_files[@]}"; do : > "${in_entries}/${in_name}"; chmod 0660 "${in_entries}/${in_name}"; done
    chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${in_entries}"
    chown "${SANDBOX_USER}:${SANDBOX_GROUP}" "${in_entries}/agent-owned"
    chmod 2770 "${in_entries}" "${in_entries}/node_modules" "${in_entries}/node_modules/pkg" "${in_entries}/excl" \
        "${in_entries}/globbed" "${in_entries}/"$'odd\npart'
    chmod 0700 "${in_entries}/private"
    setfacl -m "g:${SANDBOX_GROUP}:rwx,d:g:${SANDBOX_GROUP}:rwx,d:u:${PROJECTS_USER}:rwx" "${in_entries}"
    for in_name in "${in_entry_files[@]}"; do
        [[ "${in_name}" == walked ]] && continue
        setfacl -m "u:${PROJECTS_USER}:rw-,g:${SANDBOX_GROUP}:rw-" "${in_entries}/${in_name}"
    done
    setfacl -n -m "u:${PROJECTS_USER}:rwx,g:${SANDBOX_GROUP}:rwx,m::rw-" "${in_entries}/walked"
    printf 'exclude\t%s\n' "${in_entries}/excl" "${in_work}/*/globbed" > "${in_work}/entries.in"
    printf '*.pem\n' > "${in_work}/secret-patterns"; chmod 0644 "${in_work}/secret-patterns"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}/entries.in" "${in_work}/secret-patterns"
    # inspect_run under the fixture patterns file, which marks *.pem secret.
    inspect_run_with_patterns() { AI_TOOLS_SECRET_PATTERNS_FILE="${in_work}/secret-patterns" inspect_run "$@"; }
    # Control: without the glob line the globbed file is one of the records, so its absence from the next run is
    # the exclusion's.
    printf 'exclude\t%s\n' "${in_entries}/excl" > "${in_work}/entries-noglob.in"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}/entries-noglob.in"
    in_out="$(inspect_run_with_patterns "${in_entries}" "${in_work}/entries-noglob.in" --scan-group)" || true
    if grep -qF -- "narrow-acl-entry-path|$(printf '%q' "${in_entries}/globbed/narrow")|" <<< "${in_out}"; then
        pass "control: without the glob line the globbed file is a record"
    else
        fail "control: the globbed file is not a record without its glob line -- the case below is not evidence: '$(grep '^narrow-acl-entry-path' <<<"${in_out}" | tr '\n' '~')'"
    fi
    in_out="$(inspect_run_with_patterns "${in_entries}" "${in_work}/entries.in" --scan-group)" || true
    if [[ "$(grep -c '^narrow-acl-entry-path|' <<< "${in_out}" || true)" == 1 ]] \
            && grep -qF -- "narrow-acl-entry-path|$(printf '%q' "${in_entries}/narrow")|" <<< "${in_out}" \
            && inspect_has "${in_out}" "scan|narrow-acl-entries|complete|''|"; then
        pass "the entries scan records the operator's file whose entries are narrow, and none the walk does not reach or the sandbox account holds"
    else
        fail "projects inspect --scan-group over the entries tree printed '$(grep -e '^narrow-acl-entry-path' -e '^scan|entries' <<<"${in_out}" | tr '\n' '~')'"
    fi
    # The same entries on a file in the sandbox group, read as the walk would leave them: rwx under the mask,
    # so the chmod g+x the owner makes later reaches the agent, and the scan no longer lists it.
    setfacl -n -m "u:${PROJECTS_USER}:rwx,g:${SANDBOX_GROUP}:rwx,m::rw-" "${in_entries}/narrow"
    in_out="$(inspect_run "${in_entries}" "${in_work}/entries.in" --scan-group)" || true
    if [[ "$(grep -c '^narrow-acl-entry-path|' <<< "${in_out}" || true)" == 0 ]] && inspect_has "${in_out}" "scan|narrow-acl-entries|complete|''|"; then
        pass "after the walk's entries, the file is no longer listed"
    else
        fail "projects inspect still listed entries after the walk's state: '$(grep -e '^narrow-acl-entry-path' -e '^scan|entries' <<<"${in_out}" | tr '\n' '~')'"
    fi

    # A sealed setgid directory named with a line feed: one record, its path decoded whole, its owner's reading beside
    # it, under a complete scan.
    if [[ -n "${third_group}" ]]; then
        in_sealed="${in_work}/sealed-lf"; mk_fresh "${in_sealed}"
        in_sealed_name="${in_sealed}/"$'sealed\nsuffix'
        mkdir "${in_sealed_name}"; chown "${PROJECTS_USER}:${third_group}" "${in_sealed_name}"
        chmod 2700 "${in_sealed_name}"
        in_out="$(inspect_run "${in_sealed}" "${in_work}/empty.in")" || true
        # Counted by the record kind at the start of the line: the scan record also names the kind.
        if [[ "$(grep -c '^sealed-setgid|' <<< "${in_out}" || true)" == 1 ]] \
                && grep -qF -- "sealed-setgid|$(printf '%q' "${in_sealed_name}")|$(printf '%q' "${PROJECTS_USER}:${third_group} 2700")|" <<< "${in_out}" \
                && inspect_has "${in_out}" "scan|sealed-setgid|complete|''|"; then
            pass "a sealed setgid directory named with a line feed is one record, its path whole"
        else
            fail "projects inspect over a sealed name holding a line feed printed '$(grep sealed <<<"${in_out}" | tr '\n' '~')'"
        fi
    else
        skip "a sealed setgid name holding a line feed" "neither tty nor users is a group here apart from the projects group"
    fi

    # Refusals: an input record that does not decode, a second path, an unknown option. Each exits non-zero,
    # which the claim reads as a tree not read.
    printf 'exclude\t\\q\n' > "${in_work}/bad.in"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}/bad.in"
    in_out="$(inspect_run "${in_control}" "${in_work}/bad.in")" || true
    if [[ "${in_out}" != *"rc=0"* ]]; then pass "an input record that does not decode exits non-zero (${in_out##*$'\n'})"
    else fail "projects inspect accepted an input record that does not decode"; fi
    in_out="$(inspect_run "${in_control}" "${in_work}/empty.in" --bogus)" || true
    if inspect_has "${in_out}" "rc=2"; then pass "an unknown option is a usage refusal, exit 2"
    else fail "projects inspect --bogus printed '$(tr '\n' '~' <<<"${in_out}")'"; fi

    # `--verify` answers each input path: a path removed after the scan reads gone.
    printf 'group\t%s\n' "${in_work}/absent" > "${in_work}/verify.in"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_work}/verify.in"
    in_out="$(inspect_run "${in_control}" "${in_work}/verify.in" --verify)" || true
    if grep -qF -- "verify|group|$(printf '%q' "${in_work}/absent")|gone|" <<< "${in_out}" && inspect_has "${in_out}" "rc=0"; then
        pass "--verify writes one verify record per input path"
    else
        fail "projects inspect --verify printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi
fi

# The parser, over fixture streams written in the framing: each state token, a group drift path holding a tab, then
# the variations that must read as a tree not read.
# shellcheck disable=SC2016  # the $N are for the inner `bash -c`, not this shell -- do not expand here
in_parse() {  # in_parse <stream-file> <child-status> [verify]
    runuser -u "${PROJECTS_USER}" -- bash -c \
        'cli="$1"; stream="$2"; child_status="$3"; mode="$4"; set --
         source "${cli}" >/dev/null 2>&1 || exit 99
         declare -F claim_read_owner_inspection >/dev/null || exit 98
         remove_run_files() { rm -rf -- "${CLAIM_WORK}"; }
         claim_load_libraries >/dev/null 2>&1 || exit 97
         ensure_claim_work_directory; ai_tools_records_base__begin_report
         # A name of its own: the stub runs inside the collector, whose locals it would otherwise read.
         claim_run_inspect() { cat "${stream}"; return "${child_status}"; }
         d=/proj
         if [[ "${mode}" == verify ]]; then
             label_drift=(/proj/l1 /proj/l2); drift=(/proj/g1); paths_with_narrow_acl_entries=(/proj/e1)
             claim_read_owner_verification labels groups details present entries entry_details >/dev/null
             printf "verify=%s\n" "$(printf "%s " "${labels[@]}")"
             printf "present=%s\n" "${present[0]:-}"
             printf "entries=%s\n" "${entries[0]:-}"
             rc=0; ai_tools_records_base__get_exit_status || rc=$?; printf "exit=%s\n" "${rc}"
             exit 0
         fi
         filemode="" owngap="" acl="" labelled="" git="" inspect_pristine="" root_mode=""
         drift=() drift_before=() drift_types=() drift_skipped=() group_scan_detail="" group_capped=false
         skipped_capped=false label_drift=() label_subject_types=(); declare -A label_drift_types=()
         label_scan_detail="" label_capped=false sealed_setgid=() ancestor_configs=() sealed_setgid_scan_result=complete
         ancestor_config_scan_result=complete paths_with_narrow_acl_entries=() narrow_acl_entry_before=() narrow_acl_entry_scan_detail="" narrow_acl_entry_capped=false
         masked_paths=() masked_scan_detail="" masked_capped=false root_acl_verdict="" root_acl_detail=""
         left_other_bits_count=0 left_entry_total=0 left_unread_total=0
         declare -A masked_kinds=() masked_details=()
         listed=true; [[ "${mode}" == unlisted ]] && listed=false
         rc=0; claim_read_owner_inspection "${listed}" || rc=$?
         if [[ "${mode}" == removal ]]; then
             printf "rc=%s count=%s entries=%s unverified=%s kept=%s capped=%s failure=%s\n" "${rc}" \
                 "${left_other_bits_count}" "${left_entry_total}" "${left_unread_total}" "${#masked_paths[@]}" \
                 "${masked_capped}" "${INSPECT_FAILURE}"
             exit 0
         fi
         if [[ "${mode}" == masked ]]; then
             printf "rc=%s root=%s/%s masked=%s/%s/%s detail=%s\n" "${rc}" "${root_acl_verdict}" "${root_acl_detail}" \
                 "${masked_paths[0]:-}" "${masked_kinds[${masked_paths[0]:-x}]:-}" "${masked_details[${masked_paths[0]:-x}]:-}" \
                 "${masked_scan_detail}"
             exit 0
         fi
         if [[ "${mode}" == detail ]]; then
             # The listing the Review block prints: the owner-side readings, each path once.
             path_detail_lines "${drift[@]}" "${sealed_setgid[@]}"
             printf "ancestor-config=%s\n" "${ancestor_config_scan_result}"
             exit 0
         fi
         printf "rc=%s failure=%s\n" "${rc}" "${INSPECT_FAILURE}"
         printf "state=%s/%s/%s/%s/%s/%s/%s drift=%s entries=%s\n" "${filemode}" "${git}" "${owngap}" "${acl}" \
             "${labelled}" "${inspect_pristine}" "${root_mode}" "$(printf "%q" "${drift[0]:-}")" \
             "$(printf "%q" "${paths_with_narrow_acl_entries[0]:-}")"' \
        _ "${CLI}" "$1" "$2" "${3:-}"
}
in_stream="${in_work}/stream"
# The base carries every record a listed claim requires but the ancestor-configuration scan, which each stream adds
# in the form it is about: owngap false asks for the group scan, with acl false the entries scan, and labelled na
# does not ask for the label scan.
printf '%s\n' 'state	filemode	false' 'state	git	true' 'state	owngap	false' 'state	acl	false' \
    'state	labelled	na' 'state	pristine	false' 'state	root-mode	750' \
    'group-drift	/proj/a\tb	op:dev 664	file	reachable	secret' 'scan	group	complete	' \
    'narrow-acl-entry-path	/proj/e1	op:ai-tools 660' 'scan	narrow-acl-entries	complete	' \
    'scan	sealed-setgid	complete	' 'root-acl	none	' 'scan	masked-entries	complete	' 'left-paths	0	0	0' \
    > "${in_stream}.base"
{ cat "${in_stream}.base"; printf 'scan\tancestor-config\tcomplete\t\n'; } > "${in_stream}"
grep -v root-mode "${in_stream}" > "${in_stream}.missing"
{ cat "${in_stream}"; printf 'scan\tlabel\tcomplete\t\\q\n'; } > "${in_stream}.undecoded"
# A required scan missing, one stream per kind; a labelled root asks for the label scan.
grep -v $'^scan\tsealed-setgid\t' "${in_stream}" > "${in_stream}.no-sealed-setgid"
cp "${in_stream}.base" "${in_stream}.no-ancestor-config"
grep -v $'^scan\tgroup\t' "${in_stream}" > "${in_stream}.no-group"
grep -v $'^scan\tnarrow-acl-entries\t' "${in_stream}" > "${in_stream}.no-narrow-acl-entries"
sed $'s/^state\tlabelled\tna$/state\tlabelled\ttrue/' "${in_stream}" > "${in_stream}.no-label"
grep -v $'^scan\tmasked-entries\t' "${in_stream}" > "${in_stream}.no-masked-entries"
grep -v $'^root-acl\t' "${in_stream}" > "${in_stream}.no-root-acl"
{ cat "${in_stream}"; printf 'root-acl\tnone\t\n'; } > "${in_stream}.root-acl-twice"
sed $'s/^root-acl\tnone\t$/root-acl\tmasked\tuser:65534:rwx/' "${in_stream}" > "${in_stream}.root-acl-verdict"
# A path the scan names, with its entry and its owner's reading, and a root it names, read back by the parser.
sed $'s/^root-acl\tnone\t$/root-acl\tentry\tuser:65534:rwx/' "${in_stream}" > "${in_stream}.longer-list"
printf 'masked-entry\t/proj/m1\tentry\tuser:65534:rw-\top:op 640\n' >> "${in_stream}.longer-list"
sed $'s/^left-paths\t0\t0\t0$/left-paths\t1\t0\t0/' "${in_stream}.longer-list" > "${in_stream}.masked"
# The count of the paths the claim leaves holding permissions for others: missing, twice, and not a number, each a tree
# not read; and a count of 1 beside more masked-entry records than the list keeps, none of which the count is read from.
grep -v $'^left-paths\t' "${in_stream}" > "${in_stream}.no-left-paths"
{ cat "${in_stream}"; printf 'left-paths\t0\t0\t0\n'; } > "${in_stream}.left-paths-twice"
sed $'s/^left-paths\t0\t0\t0$/left-paths\t0\tx\t0/' "${in_stream}" > "${in_stream}.left-paths-word"
# Counts outside what the producer writes: more paths holding permissions for others than paths counted, a leading zero
# bash arithmetic reads as octal, and a count past the 18 digits its arithmetic holds whole.
sed $'s/^left-paths\t0\t0\t0$/left-paths\t0\t0\t1/' "${in_stream}" > "${in_stream}.left-paths-more-other-bits"
sed $'s/^left-paths\t0\t0\t0$/left-paths\t0\t0\t08/' "${in_stream}" > "${in_stream}.left-paths-leading-zero"
sed $'s/^left-paths\t0\t0\t0$/left-paths\t1000000000000000000\t0\t0/' "${in_stream}" \
    > "${in_stream}.left-paths-past-the-bound"
{ sed $'s/^left-paths\t0\t0\t0$/left-paths\t201\t0\t1/' "${in_stream}"
  for (( in_i = 0; in_i <= 200; in_i++ )); do printf 'masked-entry\t/proj/m%s\tentry\tuser:65534:rw-\top:op 640\n' "${in_i}"; done
} > "${in_stream}.beyond-cap"
# A second record for one scan kind, and for one state token.
{ cat "${in_stream}"; printf 'scan\tsealed-setgid\tcomplete\t\n'; } > "${in_stream}.scan-twice"
{ cat "${in_stream}"; printf 'state\tgit\tfalse\n'; } > "${in_stream}.state-twice"
# A verify record carries six fields: the kind, the path, the outcome, the check's reason, and the owner's reading
# of a group path after the check.
printf '%b' 'verify\tlabel\t/proj/l1\tfixed\t\t\n' 'verify\tgroup\t/proj/g1\tnot-fixed\tnot repaired\top:dev 664\n' \
    'verify\tnarrow-acl-entries\t/proj/e1\tfixed\t\top:ai-tools 660\n' > "${in_stream}.verify"
# The listing's readings: a sealed-setgid path the owner measured, and an ancestor-configuration check not made.
{ cat "${in_stream}.base"; printf 'sealed-setgid\t/proj/sealed\top:other 2700\n'
  printf 'scan\tancestor-config\tnot-made\tthe ancestor-config library did not load\n'; } > "${in_stream}.detail"
chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${in_stream}"*
in_out="$(in_parse "${in_stream}" 0)" || true
if [[ "${in_out}" == *"rc=98"* || "${in_out}" == *"rc=99"* ]]; then
    skip "the inspect stream's parser" "the installed CLI predates the owner-side read"
else
    if [[ "${in_out}" == "rc=0 failure="$'\n'"state=false/true/false/false/na/false/750 drift=$'/proj/a\tb' entries=/proj/e1" ]]; then
        pass "a complete stream fills every state token and the drift lists, a tab in a path decoded"
    else
        fail "the parser over a complete stream printed '$(tr '\n' '~' <<<"${in_out}")'"
    fi
    in_out="$(in_parse "${in_stream}.missing" 0)" || true
    if [[ "${in_out}" == "rc=1 failure=projects inspect did not report root-mode"* ]]; then
        pass "a stream missing a state token is a tree not read"
    else fail "the parser over a stream missing root-mode printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.undecoded" 0)" || true
    if [[ "${in_out}" == "rc=1 failure=a record of projects inspect did not decode"* ]]; then
        pass "a record that does not decode is a tree not read"
    else fail "the parser over an undecodable record printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    for in_scan in sealed-setgid ancestor-config group narrow-acl-entries label masked-entries; do
        in_out="$(in_parse "${in_stream}.no-${in_scan}" 0)" || true
        if [[ "${in_out}" == "rc=1 failure=projects inspect did not report its ${in_scan} scan"* ]]; then
            pass "a stream missing the ${in_scan} scan the claim asked for is a tree not read"
        else fail "the parser over a stream missing the ${in_scan} scan printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    done
    in_out="$(in_parse "${in_stream}.no-root-acl" 0)" || true
    if [[ "${in_out}" == "rc=1 failure=projects inspect did not report the project directory's ACL"* ]]; then
        pass "a stream without the project directory's ACL reading is a tree not read"
    else fail "the parser over a stream without root-acl printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    for in_bad in root-acl-twice root-acl-verdict; do
        in_out="$(in_parse "${in_stream}.${in_bad}" 0)" || true
        if [[ "${in_out}" == "rc=1 failure=projects inspect printed a record the claim does not read"* ]]; then
            pass "a stream with ${in_bad//-/ } is a tree not read"
        else fail "the parser over ${in_bad} printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    done
    in_out="$(in_parse "${in_stream}.masked" 0 masked)" || true
    if [[ "${in_out}" == "rc=0 root=entry/user:65534:rwx masked=/proj/m1/entry/user:65534:rw- detail=" ]]; then
        pass "the root's reading and a named path are read back with their entries"
    else fail "the parser over a masked stream printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.no-left-paths" 0)" || true
    if [[ "${in_out}" == "rc=1 failure=projects inspect did not report the totals of the paths the claim leaves"* ]]; then
        pass "a stream without the totals of the paths the claim leaves is a tree not read"
    else fail "the parser over a stream without left-paths printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    for in_bad in left-paths-twice left-paths-word left-paths-more-other-bits left-paths-leading-zero \
            left-paths-past-the-bound; do
        in_out="$(in_parse "${in_stream}.${in_bad}" 0)" || true
        if [[ "${in_out}" == "rc=1 failure=projects inspect printed a record the claim does not read"* ]]; then
            pass "a stream with ${in_bad//-/ } is a tree not read"
        else fail "the parser over ${in_bad} printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    done
    in_out="$(in_parse "${in_stream}.longer-list" 0)" || true
    if [[ "${in_out}" == "rc=1 failure=projects inspect listed more paths the claim leaves than its totals count"* ]]; then
        pass "a stream listing more paths the claim leaves than its totals count is a tree not read"
    else fail "the parser over a list longer than its totals printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.beyond-cap" 0 removal)" || true
    if [[ "${in_out}" == "rc=0 count=1 entries=201 unverified=0 kept=200 capped=true failure=" ]]; then
        pass "the removal and the totals are read from their own record, beside a list the cap stopped"
    else fail "the parser over a stream past the cap printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.no-group" 0 unlisted)" || true
    if [[ "${in_out}" == "rc=0 failure="* ]]; then
        pass "control: an unlisted claim does not ask for the group scan, and a stream without it reads whole"
    else fail "the parser over an unlisted stream without the group scan printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    for in_twice in scan state; do
        in_out="$(in_parse "${in_stream}.${in_twice}-twice" 0)" || true
        if [[ "${in_out}" == "rc=1 failure=projects inspect printed a record the claim does not read"* ]]; then
            pass "a second ${in_twice} record for one kind is a tree not read"
        else fail "the parser over a repeated ${in_twice} record printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    done
    in_out="$(in_parse "${in_stream}" 4)" || true
    if [[ "${in_out}" == "rc=1 failure=projects inspect exited 4"* ]]; then
        pass "a child that exits non-zero is a tree not read, its status named"
    else fail "the parser over a child exiting 4 printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.verify" 0 verify)" || true
    if [[ "${in_out}" == "verify=fixed unverified "$'\n'"present=op:dev 664"$'\n'"entries=fixed"$'\n'"exit=5" ]]; then
        pass "a verify stream missing one path reads that path unverified alone, the owner's present reading kept, exit 5"
    else fail "the verify parser printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
    in_out="$(in_parse "${in_stream}.detail" 0 detail)" || true
    if grep -qE 'op:dev +664 ' <<< "${in_out}" && grep -qE 'op:other +2700 .*/proj/sealed' <<< "${in_out}" \
            && grep -qxF "ancestor-config=not-made" <<< "${in_out}"; then
        pass "the listing shows the owner-side readings, and an ancestor-configuration check not made is kept"
    else fail "the listing over the owner-side readings printed '$(tr '\n' '~' <<<"${in_out}")'"; fi
fi

# ── agent_can_traverse ───────────────────────────────────────────────────────────────────────
# The read behind the traverse grant: whether the sandbox account can enter a directory, decided as the kernel decides
# it. Each row is one entry the algorithm consults, and the two that carry weight are the ones a mode read gets wrong:
# a named-user entry the mask narrows to no permission (a `chmod 700` after an earlier grant), which must read
# as blocked so the grant is offered again, and a named-user entry denying execute beside world execute, which must read
# as blocked because a named entry is consulted ahead of the other entry.
section "agent_can_traverse: the kernel's access order, mask included (unit)"
if ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1 \
        || ! getent passwd "${SANDBOX_USER}" >/dev/null 2>&1 || ! getent group "${SANDBOX_GROUP}" >/dev/null 2>&1; then
    skip "agent_can_traverse" "setfacl/getfacl or the ${SANDBOX_USER} account is unavailable"
else
    ct_work="${TESTDIR}/ct"; mkdir -p "${ct_work}"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ct_work}"; chmod 0755 "${ct_work}"
    # ct_dir <name> <mode> [setfacl-spec...]: a directory of the projects user at <mode>, with the ACL specs applied
    # in order; a spec `chmod:<mode>` re-modes the directory after the entries before it, which is how a mask narrows.
    ct_dir() {
        local name="$1" mode="$2" spec; shift 2
        mkdir -p "${ct_work}/${name}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${ct_work}/${name}"
        chmod "${mode}" "${ct_work}/${name}"
        for spec in "$@"; do
            if [[ "${spec}" == chmod:* ]]; then chmod "${spec#chmod:}" "${ct_work}/${name}"
            else setfacl -m "${spec}" "${ct_work}/${name}"; fi
        done
    }
    ct_is() {  # ct_is <name> <yes|no> <what>
        local rc=0; call agent_can_traverse "${ct_work}/$1" >/dev/null 2>&1 || rc=$?
        if (( rc == 99 )); then fail "agent_can_traverse: $3 -- CLI not sourceable"
        elif { [[ "$2" == yes ]] && (( rc == 0 )); } || { [[ "$2" == no ]] && (( rc == 1 )); }; then pass "agent_can_traverse: $3 -> $2"
        else fail "agent_can_traverse: $3 -> exit ${rc}, want $2"; fi
    }
    ct_dir world 0711;                                             ct_is world      yes "world execute"
    ct_dir closed 0700;                                            ct_is closed     no  "owner-only, no ACL"
    ct_dir named 0700 "u:${SANDBOX_USER}:--x";                     ct_is named      yes "named-user entry with execute"
    ct_dir masked 0700 "u:${SANDBOX_USER}:--x" chmod:0700;         ct_is masked     no  "named-user entry under mask ---"
    ct_dir denied 0711 "u:${SANDBOX_USER}:---";                    ct_is denied     no  "named-user entry denying execute beside world execute"
    ct_dir ngroup 0700 "g:${SANDBOX_GROUP}:--x";                   ct_is ngroup     yes "named-group entry with execute"
    ct_dir ogroup 0710; chgrp "${SANDBOX_GROUP}" "${ct_work}/ogroup"; ct_is ogroup   yes "owning group is the sandbox group, group execute"
    ct_dir fgroup 0710;                                            ct_is fgroup     no  "group execute for a group that is not the sandbox group"
    # An ACL read that fails is neither answer: the mode bits would read `world` as traversable over a named entry
    # denying it, so the function returns 2 and the caller reads the directory as blocked and not grantable.
    ct_rc=0
    # shellcheck disable=SC2016  # the expansion is the inner shell's
    call_script 'getfacl() { return 1; }; agent_can_traverse "${args[0]}"' "${ct_work}/world" >/dev/null 2>&1 || ct_rc=$?
    if (( ct_rc == 2 )); then
        pass "agent_can_traverse: an ACL read that fails -> 2, not the mode bits' answer"
    else
        fail "agent_can_traverse: an ACL read that fails -> exit ${ct_rc}, want 2"
    fi

    # ── grant_ancestor_traversal ─────────────────────────────────────────────────────────────
    # The apply behind the grant. `setfacl -m` recalculates the mask to the union of the group-class entries, so
    # a named group at rwx under mask --- would end at full access; the grant sets the mask to what it was plus
    # execute, and the plan names the entry that gains traverse with the account so the prompt can list it.
    section "grant_ancestor_traversal: the mask rises to execute and no further (unit)"
    ct_dir maskw 0700 "g:${PROJECTS_GROUP}:rwx" chmod:0700
    ct_dir bare  0700
    # gr_plan <name>: print the widened entries the plan names for a fixture, one per line.
    gr_plan() {
        # shellcheck disable=SC2016  # the expansions are the inner shell's
        call_script '_ai_tools__read_traverse_grant "${args[0]}" || exit 3
            printf "%s\n" "${TRAVERSE_GRANT_WIDENED[@]}"' "${ct_work}/$1" 2>/dev/null
    }
    # gr_apply <name>: run the grant over a fixture as the projects user; the function reads its list from the global.
    gr_apply() {
        # shellcheck disable=SC2016  # the expansion is the inner shell's
        call_script 'TRAVERSAL_GRANT_PATHS=("${args[0]}"); grant_ancestor_traversal' "${ct_work}/$1" >/dev/null 2>&1
    }
    gr_out="$(gr_plan maskw)" || true
    if [[ "${gr_out}" == "group:${PROJECTS_GROUP} rwx" ]]; then
        pass "the traverse reading names the masked entry that gains traverse"
    else
        fail "the traverse reading over a masked rwx group: $(tr '\n' '|' <<< "${gr_out}")"
    fi
    gr_out="$(gr_plan bare)" || true
    if [[ -z "${gr_out}" ]]; then
        pass "the traverse reading names no entry on a directory with no mask"
    else
        fail "the traverse reading over a bare 700 directory: $(tr '\n' '|' <<< "${gr_out}")"
    fi
    if gr_apply maskw && gr_apply bare; then
        gr_acl="$(getfacl -p -c -E -- "${ct_work}/maskw" 2>/dev/null | tr '\n' ' ')"
        if [[ "${gr_acl}" == *"user:${SANDBOX_USER}:--x "* && "${gr_acl}" == *"mask::--x "* ]]; then
            pass "grant_ancestor_traversal grants traverse and raises the mask to --x, not to rwx"
        else
            fail "grant over a masked rwx group left: ${gr_acl}"
        fi
        if [[ "$(getfacl -p -c -- "${ct_work}/maskw" 2>/dev/null | grep "^group:${PROJECTS_GROUP}:")" == "group:${PROJECTS_GROUP}:rwx"$'\t'"#effective:--x" ]]; then
            pass "the masked group's effective permissions gain execute alone"
        else
            fail "the masked group's effective permissions: $(getfacl -p -c -- "${ct_work}/maskw" 2>/dev/null | grep "^group:${PROJECTS_GROUP}:")"
        fi
        gr_acl="$(getfacl -p -c -E -- "${ct_work}/bare" 2>/dev/null | tr '\n' ' ')"
        if [[ "${gr_acl}" == *"user:${SANDBOX_USER}:--x "* && "${gr_acl}" == *"group::--- "* && "${gr_acl}" == *"mask::--x "* ]]; then
            pass "grant_ancestor_traversal on a directory with no mask leaves the owning group at ---"
        else
            fail "grant over a bare 700 directory left: ${gr_acl}"
        fi
        ct_is maskw yes "the account can traverse a granted directory whose mask was ---"
    else
        fail "grant_ancestor_traversal could not be driven over the fixtures"
    fi
fi

# ── find_blocking_ancestors ──────────────────────────────────────────────────────────────────
# The walk behind the traverse grant. The kernel resolves each component on its own, so what the walk must not do is
# stop at the first directory the account can enter: a 700 directory that is the parent of a 755 one blocks the path,
# and a walk that ended at the open one would report the gap closed with the outer one still shut. A blocker no grant
# covers ends the walk, since a grant on a directory inside it could not open the path.
section "find_blocking_ancestors: every ancestor up to / is read, and only an ungrantable blocker ends the walk (unit)"
fb_work="${TESTDIR}/fb"
mkdir -p "${fb_work}/private/open/proj" "${fb_work}/foreign/mine/proj"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${fb_work}"
chown root:root "${fb_work}/foreign"
chmod 0755 "${fb_work}" "${fb_work}/private/open" "${fb_work}/private/open/proj" "${fb_work}/foreign/mine/proj"
chmod 0700 "${fb_work}/private" "${fb_work}/foreign" "${fb_work}/foreign/mine"
# The foreign parent lets the projects user through and not the sandbox account, the shape of a real claim: the operator
# reaches its own tree, so the walk can read `mine` and must stop at `foreign`, which it cannot grant.
fb_foreign=false
if command -v setfacl >/dev/null 2>&1 && setfacl -m "u:${PROJECTS_USER}:--x" "${fb_work}/foreign" 2>/dev/null; then
    fb_foreign=true
fi
# fb_walk <dir>: print one `G=<path>` line per grant path and one `B=<path>` line, from the sourced shell.
fb_walk() {
    # shellcheck disable=SC2016  # the expansions are the inner shell's
    call_script 'find_blocking_ancestors "${args[0]}"
        printf "G=%s\n" "${TRAVERSAL_GRANT_PATHS[@]}"; printf "B=%s\n" "${TRAVERSAL_BLOCKED_PATH}"' "$1" 2>/dev/null
}
fb_out="$(fb_walk "${fb_work}/private/open/proj")" || true
if [[ "${fb_out}" == "G=${fb_work}/private"$'\n'"B=" ]]; then
    pass "find_blocking_ancestors reads past an open directory to its closed parent"
else
    fail "find_blocking_ancestors over 700/755/proj: $(tr '\n' '|' <<< "${fb_out}")"
fi
if ${fb_foreign}; then
    fb_out="$(fb_walk "${fb_work}/foreign/mine/proj")" || true
    if [[ "${fb_out}" == "G=${fb_work}/foreign/mine"$'\n'"B=${fb_work}/foreign" ]]; then
        pass "find_blocking_ancestors collects the grantable blocker and stops at its foreign parent"
    else
        fail "find_blocking_ancestors over root-700/700/proj: $(tr '\n' '|' <<< "${fb_out}")"
    fi
else
    skip "find_blocking_ancestors over a foreign parent" "setfacl is unavailable to give the projects user traverse"
fi
# An ancestor whose ACL could not be read is the blocker, whoever owns it, and the reason names the read: a grant
# offered on a state the walk did not read would widen on a guess.
# shellcheck disable=SC2016  # the expansions are the inner shell's
fb_out="$(call_script 'getfacl() { return 1; }; find_blocking_ancestors "${args[0]}"
    printf "G=%s\n" "${TRAVERSAL_GRANT_PATHS[@]}"; printf "B=%s R=%s\n" "${TRAVERSAL_BLOCKED_PATH}" "${TRAVERSAL_BLOCKED_REASON}"' \
    "${fb_work}/private/open/proj" 2>/dev/null)" || true
if [[ "${fb_out}" == "G="$'\n'"B=${fb_work}/private/open R=its permissions could not be read" ]]; then
    pass "find_blocking_ancestors reads an unreadable ACL as a blocker no grant covers, and names the read"
else
    fail "find_blocking_ancestors under a failing getfacl: $(tr '\n' '|' <<< "${fb_out}")"
fi

# ── normalize_clone ──────────────────────────────────────────────────────────────────────────
# The step that opens a clone to the agent group once the gate has passed. What it must not do: change a path the gate
# did not scan -- chmod follows a symlink named on its command line, so a tracked link to a file outside the clone would
# take its target's mode with it -- and re-open a path the gate locked, which `-path` would miss if the locked name
# carried a pattern character (the bracket here) and were not escaped, or ended in a newline a `$(...)` capture
# of the escaped pattern would strip.
# ── sandbox_finalize: the order of the opening steps ──────────────────────────────────────────
# relabel_clone walks the clone by path, and once normalize_clone has opened the tree the sandbox account can rename
# a directory in it mid-walk. So the relabel runs while the root is still owner-only, ahead of the guard's removal
# and the normalize, and a resume over a clone already opened runs neither. A relabel that fails stops the create
# with the clone private, the guard in place and the allowlist entry rolled back. Every step around them is stubbed
# and the order recorded on a descriptor of its own, since the stopping arm leaves through `die`, which exits.
section "sandbox_finalize: the clone is labelled while it is still private (unit)"
# shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
finalize_order='
    exec 3>&1
    reg_allow()            { printf "reg_allow " >&3; }
    unreg_allow()          { printf "unreg_allow " >&3; }
    secret_gate()          { return 0; }
    drop_lockdown_guard()  { printf "drop_lockdown_guard " >&3; }
    clear_lockdown_guard() { printf "clear_lockdown_guard " >&3; }
    clone_is_private()     { [[ "${stub_private}" == yes ]]; }
    _ai_tools__find_clone_opening_conflict() {
        printf "opening_check " >&3
        [[ "${stub_opening}" == ok ]] && return 0
        CLONE_OPENING_KIND=entry CLONE_OPENING_PATH="$1/f" CLONE_OPENING_DETAIL=user:65533:rw-
        CLONE_OPENING_MASK_SET=access CLONE_OPENING_CURRENT_MASK=--- CLONE_OPENING_PROPOSED_MASK=rw-
        return 1
    }
    relabel_clone()        { printf "relabel_clone " >&3; [[ "${stub_label}" == ok ]]; }
    normalize_clone()      { printf "normalize_clone " >&3; }
    reg_ownership()        { printf "reg_ownership:%s " "$2" >&3; }
    claim_setfacl()        { printf "claim_setfacl:%s " "$2" >&3; }
    clone_access_ready()   { printf "clone_access_ready " >&3; [[ "${stub_ready}" == yes ]]; }
    reg_safedir()          { printf "reg_safedir " >&3; return 0; }
    stub_private="${args[1]}"; stub_label="${args[2]}"; stub_ready="${args[3]:-yes}"; stub_opening="${args[4]:-ok}"
    rc=0; sandbox_finalize "${args[0]}" >/dev/null 2>&1 || rc=$?
    printf "returned=%s" "${rc}" >&3
'
opening_steps="reg_allow opening_check relabel_clone clear_lockdown_guard normalize_clone reg_ownership:force claim_setfacl:true"
order="$(call_script "${finalize_order}" "${TESTDIR}/clone" yes ok 2>/dev/null || true)"
if [[ "${order}" == "${opening_steps} clone_access_ready reg_safedir returned=0" ]]; then
    pass "a private clone is read for the opening, relabelled before its guard comes off, opened, then regrouped and setgid by root"
else
    fail "the finalize order on a private clone was: ${order:-<none>}"
fi
order="$(call_script "${finalize_order}" "${TESTDIR}/clone" no ok 2>/dev/null || true)"
if [[ "${order}" == "reg_allow clear_lockdown_guard clone_access_ready reg_safedir returned=0" ]]; then
    pass "a resume over a clone already opened runs neither the opening's reading, the relabel, the normalize nor the root steps, and reads it back"
else
    fail "the finalize order on an opened clone was: ${order:-<none>}"
fi
order="$(call_script "${finalize_order}" "${TESTDIR}/clone" yes ok no 2>/dev/null || true)"
if [[ "${order}" == "${opening_steps} clone_access_ready reg_safedir returned=1" ]]; then
    pass "a clone the read-back finds outside one group is registered and reported not ready (exit 1)"
else
    fail "the finalize over a failed read-back was: ${order:-<none>}"
fi
order_status=0
order="$(call_script "${finalize_order}" "${TESTDIR}/clone" yes failed 2>/dev/null)" || order_status=$?
if [[ "${order}" == "reg_allow opening_check relabel_clone unreg_allow " ]] && (( order_status != 0 )); then
    pass "a failed clone label stops the create with the guard in place, the entry rolled back and nothing opened"
else
    fail "the finalize after a failed clone label ran: ${order:-<none>} (exit ${order_status})"
fi
order_status=0
order="$(call_script "${finalize_order}" "${TESTDIR}/clone" yes ok yes conflict 2>/dev/null)" || order_status=$?
if [[ "${order}" == "reg_allow opening_check unreg_allow " ]] && (( order_status != 0 )); then
    pass "an opening that would widen another account's entry stops ahead of the label, the entry rolled back and the guard in place"
else
    fail "the finalize after an opening conflict ran: ${order:-<none>} (exit ${order_status})"
fi

# ── The clone opening's reading ─────────────────────────────────────────────────────────────────
# The opening reads each path normalize_clone writes, ahead of its first write, and stops on a path where one of its
# writes would give another account's entry a permission, and on each reading it could not make. The fixture is
# a private clone in an area without a default ACL: the clone as git leaves it under umask 077 reads clean, the control;
# a file given another account's entry under a mask of --- reads as that entry, with the mask it holds and the one
# the opening's chmod would set; the same file among the locked paths, which normalize_clone prunes, reads clean;
# and, once the area carries a default ACL, a directory's default entry the area's default mask would widen reads
# under the default set. A walk that failed, a record that did not read, and an area whose default ACL did not read each
# stop it with their own kind.
section "_ai_tools__find_clone_opening_conflict: the opening is read ahead of its first write (unit)"
# The fixture clone is in the sandbox group, as a fresh clone is in the clone area, under a fixture area; the area is
# read once for the template the merge writes. The rows: an entry the chmod would bring into effect, a locked path left
# out, a directory's default entry under a narrower template mask, a path in another group whatever its bits, a template
# naming another account, a template whose mask does not validate, an area, a walk and a record that did not read,
# and the merge normalize_clone writes from the template alone.
op_area="${TESTDIR}/opening-area"; op_clone="${op_area}/clone"
mkdir -p "${op_clone}/sub"
printf 'x\n' > "${op_clone}/f"; printf 'y\n' > "${op_clone}/sub/g"
chown -R "${PROJECTS_USER}:${SANDBOX_GROUP}" "${op_clone}"; chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${op_area}"
chmod 0755 "${op_area}"; chmod 0700 "${op_clone}" "${op_clone}/sub"; chmod 0600 "${op_clone}/f" "${op_clone}/sub/g"
# shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
opening_case='
    declare -F _ai_tools__find_clone_opening_conflict >/dev/null || exit 98
    case "${args[1]}" in
        area-unread) getfacl() { local a; for a in "$@"; do [[ "${a}" != -d ]] || return 1; done; command getfacl "$@"; } ;;
        area-invalid) getfacl() {
                local a; for a in "$@"; do
                    [[ "${a}" != -d ]] || { printf "user::rwx\ngroup::r-x\ngroup:%s:rwx\nmask::rw\nother::---\n" \
                        "$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)"; return 0; }
                done; command getfacl "$@"; } ;;
        walk-failed) find() { printf "find: a directory did not read\n" >&2; return 1; } ;;
        record-unread)
            claim_load_libraries >/dev/null 2>&1 || exit 97
            ai_tools_project_permissions__read_tree_acl_records() {
                local -n _stub_records="$4" _stub_detail="$5"
                _stub_records=(unread "${args[0]}/f" f "" "" "Permission denied")
                _stub_detail="1 path did not read"
                return 1
            } ;;
    esac
    rc=0; _ai_tools__find_clone_opening_conflict "${args[0]}" "${args[@]:2}" >/dev/null 2>&1 || rc=$?
    printf "rc=%s kind=%s path=%s detail=%s set=%s current=%s proposed=%s template=%s\n" "${rc}" "${CLONE_OPENING_KIND}" \
        "${CLONE_OPENING_PATH}" "${CLONE_OPENING_DETAIL}" "${CLONE_OPENING_MASK_SET}" "${CLONE_OPENING_CURRENT_MASK}" \
        "${CLONE_OPENING_PROPOSED_MASK}" "${CLONE_OPENING_TEMPLATE}"
'
op_rc=0
op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null)" || op_rc=$?
if [[ "${op_rc}" -eq 98 ]]; then
    skip "the clone opening's reading" "the installed CLI predates the opening's reading; deploy the checkout first"
else
    if [[ "${op_out}" == "rc=0 kind= path= "*" template=" ]]; then
        pass "a private clone in the sandbox group under an area without a default ACL reads clean, its template empty (control)"
    else
        fail "control: the private clone did not read clean: ${op_out:-<none>} (exit ${op_rc})"
    fi
    setfacl -n -m "u:65533:rw-,m::---" "${op_clone}/f"
    if [[ "$(getfacl -p -c -n -- "${op_clone}/f" 2>/dev/null)" == *$'user:65533:rw-\t#effective:---'* ]]; then
        pass "control: the fixture file holds another account's entry under a mask of ---"
    else
        fail "control: the fixture file's ACL is not the one the case reads: $(getfacl -p -c -n -- "${op_clone}/f" 2>&1 | tr '\n' '|')"
    fi
    op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=1 kind=entry path=${op_clone}/f detail=user:65533:rw- set=access current=--- proposed=rw- "* ]]; then
        pass "a file whose entry the opening's chmod would bring into effect stops it, naming the entry and both masks"
    else
        fail "a file holding a masked entry read as: ${op_out:-<none>}"
    fi
    op_out="$(call_script "${opening_case}" "${op_clone}" none "${op_clone}/f" 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=0 kind= path= "* ]]; then
        pass "the same file among the locked paths, which the opening leaves, reads clean"
    else
        fail "a locked file holding a masked entry read as: ${op_out:-<none>}"
    fi
    setfacl -x "u:65533" "${op_clone}/f"
    # A template of the sandbox group's entry under a default mask of rwx: the clone's directory holding a default entry
    # under r-x would gain under it.
    setfacl -n -m "d:u::rwx,d:g::---,d:o::---,d:u:65533:rwx,d:m::r-x" "${op_clone}/sub"
    setfacl -m "d:g:${SANDBOX_GROUP}:r-x,d:m::rwx" "${op_area}"
    op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=1 kind=entry path=${op_clone}/sub detail=default:user:65533:rwx set=default current=r-x proposed=rwx "* ]]; then
        pass "a directory's default entry the template's default mask would widen stops the opening under the default set"
    else
        fail "a directory holding a default entry under a narrower default mask read as: ${op_out:-<none>}"
    fi
    setfacl -k "${op_clone}/sub"
    op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=0 kind= path= "*" template=user::rwx,group::r-x,group:"*":r-x,mask::rwx,other::r-x" ]]; then
        pass "control: the area's default ACL of the sandbox group is the template, and the clone reads clean under it"
    else
        fail "control: the template over the sandbox group's entry: ${op_out:-<none>}"
    fi
    # A template naming another account: the merge would write it on every path.
    setfacl -m "d:u:65534:r-x" "${op_area}"
    op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=1 kind=template path=${op_area} detail=default:user:65534:r-x "* ]]; then
        pass "an area default naming another account stops the opening, naming the area and the entry"
    else
        fail "an area default naming another account read as: ${op_out:-<none>}"
    fi
    setfacl -k "${op_area}"
    # An entry of --- for another account does not grant a permission, so the merge writing it on every path
    # narrows that account.
    setfacl -m "d:u:65534:---" "${op_area}"
    op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
    if [[ "${op_out}" == "rc=0 kind= path= "*"template="*"user:65534:---"* ]]; then
        pass "an area default entry granting another account nothing passes, and the template carries it"
    else
        fail "an area default entry of ---: ${op_out:-<none>}"
    fi
    setfacl -k "${op_area}"
    # A path in another group stops the opening whatever its bits: owner-only without an ACL, with an ACL
    # that does not hold another account's entry, and with a mask already at rwx.
    for op_group_case in "no-acl" "acl:g:${SANDBOX_GROUP}:rwx,m::---" "acl-full:g:${SANDBOX_GROUP}:rwx,m::rwx"; do
        chgrp "${PROJECTS_GROUP}" "${op_clone}/sub/g"
        [[ "${op_group_case}" == no-acl ]] || setfacl -n -m "${op_group_case#*:}" "${op_clone}/sub/g"
        op_out="$(call_script "${opening_case}" "${op_clone}" none 2>/dev/null || true)"
        if [[ "${op_out}" == "rc=1 kind=group path=${op_clone}/sub/g detail=$(getent group "${PROJECTS_GROUP}" | cut -d: -f3) "* ]]; then
            pass "a path in another group stops the opening (${op_group_case%%:*})"
        else
            fail "a path in another group (${op_group_case%%:*}) read as: ${op_out:-<none>}"
        fi
        setfacl -b "${op_clone}/sub/g"; chmod 0600 "${op_clone}/sub/g"; chgrp "${SANDBOX_GROUP}" "${op_clone}/sub/g"
    done
    for op_row in "area-unread area ${op_area}" "area-invalid area ${op_area}" "walk-failed list ${op_clone}" \
            "record-unread unread ${op_clone}/f"; do
        read -r op_reading op_kind op_path <<<"${op_row}"
        op_out="$(call_script "${opening_case}" "${op_clone}" "${op_reading}" 2>/dev/null || true)"
        if [[ "${op_out}" == "rc=1 kind=${op_kind} path=${op_path} detail="?* ]]; then
            pass "${op_reading}: the opening stops as ${op_kind}, naming ${op_path##*/}"
        else
            fail "${op_reading}: expected kind ${op_kind} for ${op_path}: ${op_out:-<none>}"
        fi
    done
    # The merge writes the template the check read, and a second read of the area is not made: after the check, getfacl
    # answers the area with another account's entry, or fails, and normalize_clone writes the first template. An empty
    # template writes no ACL at all.
    setfacl -m "d:g:${SANDBOX_GROUP}:r-x" "${op_area}"
    # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
    merge_case='
        _ai_tools__find_clone_opening_conflict "${args[0]}" >/dev/null 2>&1 || { echo "check=stopped"; exit 0; }
        case "${args[1]}" in
            differ) getfacl() { local a; for a in "$@"; do [[ "${a}" != -d ]] || { printf "user::rwx\ngroup::r-x\nuser:65534:rwx\nmask::rwx\nother::---\n"; return 0; }; done; command getfacl "$@"; } ;;
            fail)   getfacl() { local a; for a in "$@"; do [[ "${a}" != -d ]] || return 1; done; command getfacl "$@"; } ;;
            empty)  CLONE_OPENING_TEMPLATE="" ;;
        esac
        normalize_clone "${args[0]}" "${CLONE_OPENING_TEMPLATE}" >/dev/null 2>&1
        printf "f=%s\n" "$(getfacl -p -c -n -- "${args[0]}/f" | grep . | tr "\n" " ")"
    '
    sandbox_gid_now="$(getent group "${SANDBOX_GROUP}" | cut -d: -f3)"
    for merge_reading in differ fail empty; do
        chmod 0600 "${op_clone}/f"; setfacl -b "${op_clone}/f"; chmod 0700 "${op_clone}" "${op_clone}/sub"
        setfacl -b "${op_clone}" "${op_clone}/sub"
        merge_out="$(call_script "${merge_case}" "${op_clone}" "${merge_reading}" 2>/dev/null || true)"
        case "${merge_reading}" in
            empty)
                if [[ "${merge_out}" == "f=user::rw- group::rw- other::--- " ]]; then
                    pass "an empty template opens the group bits and writes no ACL"
                else
                    fail "an empty template: ${merge_out:-<none>}"
                fi ;;
            *)
                if [[ "${merge_out}" == *"group:${sandbox_gid_now}:r-x"* && "${merge_out}" != *65534* ]]; then
                    pass "the merge writes the template the check read, with a second read of the area that would ${merge_reading} not consulted"
                else
                    fail "the merge after a second read that would ${merge_reading}: ${merge_out:-<none>}"
                fi ;;
        esac
    done
    setfacl -k "${op_area}"
fi

# ── relabel_clone: a host with no ai_tools policy ─────────────────────────────────────────────
# Where SELinux runs and no ai_tools policy is on the host, ai_tools_project_t does not exist to label the clone
# with, and the launch proceeds through that state, so the create proceeds unlabelled rather than stopping on a type
# the host cannot hold. getenforce answers Enforcing and matchpathcon a usr_t context, so the confinement library's real
# reader reads the module's file contexts as absent; the compiled module's presence is a fixed path, so its reader is
# stubbed. The library is sourced ahead of the stubs, and its include guard keeps relabel_clone's own source
# from replacing them. restorecon prints a marker where it is called, and a module shipped and not loaded and a reader
# that cannot be made each keep the stop.
section "relabel_clone: a host with no ai_tools policy creates the clone unlabelled (unit)"
# shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
relabel_clone_case='
    source "${CONFINEMENT_LIB}" 2>/dev/null || exit 98
    getenforce()  { printf "Enforcing\n"; }
    restorecon()  { printf "RESTORECON-CALLED\n"; return 0; }
    matchpathcon() { printf "system_u:object_r:usr_t:s0\n"; }
    case "${args[1]}" in
        module-absent)  ai_tools_confinement__read_policy_shipped() { printf no; } ;;
        module-shipped) ai_tools_confinement__read_policy_shipped() { printf yes; } ;;
        reader-failed)  ai_tools_confinement__read_policy_shipped() { printf no; }
                        ai_tools_confinement__read_module_present() { return 1; } ;;
    esac
    rc=0; relabel_clone "${args[0]}" 2>&1 || rc=$?
    printf "rc=%s\n" "${rc}"
'
for reading in module-absent module-shipped reader-failed; do
    out="$(call_script "${relabel_clone_case}" "${TESTDIR}" "${reading}" 2>&1 || true)"
    case "${reading}" in
        module-absent)
            if [[ "${out}" == *"rc=0"* && "${out}" != *RESTORECON-CALLED* && "${out}" == *"not labelled"* ]]; then
                pass "no ai_tools policy on the host: the clone is created unlabelled, says so, and no restorecon runs"
            else
                fail "no ai_tools policy on the host: ${out//$'\n'/ | }"
            fi ;;
        *)
            if [[ "${out}" == *"rc=1"* && "${out}" == *RESTORECON-CALLED* ]]; then
                pass "${reading}: the restorecon runs and the unlabelled root stops the create (control)"
            else
                fail "${reading}: expected the restorecon and rc=1: ${out//$'\n'/ | }"
            fi ;;
    esac
done

section "normalize_clone: opens files and directories alone, and keeps a locked path locked (unit)"
nc_work="${TESTDIR}/nc"; nc_out="${TESTDIR}/nc-outside"; nc_newline="${nc_work}/"$'.env.production\n'
mkdir -p "${nc_work}/config[prod]" "${nc_work}/sub"
: > "${nc_work}/config[prod]/.env"; : > "${nc_work}/plain.txt"; : > "${nc_out}"; : > "${nc_newline}"
ln -s "${nc_out}" "${nc_work}/link"
chown -R -h "${PROJECTS_USER}:${PROJECTS_GROUP}" "${nc_work}" "${nc_out}"
chmod 0700 "${nc_work}" "${nc_work}/config[prod]" "${nc_work}/sub"
chmod 0600 "${nc_work}/config[prod]/.env" "${nc_work}/plain.txt" "${nc_out}" "${nc_newline}"
if call normalize_clone "${nc_work}" "" "${nc_work}/config[prod]/.env" "${nc_newline}" >/dev/null 2>&1; then
    nc_ok=true
    [[ "$(perm "${nc_work}/plain.txt")" == 660 ]]  || { fail "normalize_clone: plain.txt is $(perm "${nc_work}/plain.txt"), want 660"; nc_ok=false; }
    [[ "$(stat -c '%a' "${nc_work}/sub")" == 2770 ]] || { fail "normalize_clone: sub is $(stat -c '%a' "${nc_work}/sub"), want 2770"; nc_ok=false; }
    ${nc_ok} && pass "normalize_clone opens a file to the group and sets setgid on a directory"
    if [[ "$(perm "${nc_out}")" == 600 ]]; then
        pass "normalize_clone leaves a symlink's target outside the clone as it was"
    else
        fail "normalize_clone changed the symlink target outside the clone: $(perm "${nc_out}")"
    fi
    if [[ "$(perm "${nc_work}/config[prod]/.env")" == 600 ]]; then
        pass "normalize_clone keeps a locked path whose name carries a pattern character locked"
    else
        fail "normalize_clone re-opened the locked path: $(perm "${nc_work}/config[prod]/.env")"
    fi
    if [[ "$(perm "${nc_newline}")" == 600 ]]; then
        pass "normalize_clone keeps a locked path whose name ends in a newline locked"
    else
        fail "normalize_clone re-opened the locked path ending in a newline: $(perm "${nc_newline}")"
    fi
else
    fail "normalize_clone could not be driven (exit $?)"
fi

# ── clone_privately and normalize_clone under the clone area's default ACL ──────────────────────
# A path created under a parent carrying a default ACL takes that ACL in place of the umask, so a `git clone`
# under umask 077 into an area carrying install.sh's `g:ai-ops` lines comes out group-accessible -- the control,
# which the case asserts first. clone_privately must produce an owner-only root and owner-only files with no ACL entry,
# and normalize_clone must then leave the tree with the ACL the area would have given it: the same normalize
# over the control is the reference, compared path by path, effective-rights comments included.
section "clone_privately: a clone is private under the area's default ACL, and opens to the area's ACL (unit)"
if ! getent group ai-ops >/dev/null 2>&1 || ! command -v setfacl >/dev/null 2>&1; then
    skip "clone privacy under the area ACL" "the ai-ops group or setfacl is absent on this host"
else
    cp_work="${TESTDIR}/clone-acl"
    mkdir -p "${cp_work}"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cp_work}"
    # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
    clone_privacy='
        work="${args[0]}"; area="${work}/area"; origin="file://${work}/origin.git"
        git init -q --bare "${work}/origin.git"
        git init -q -b main "${work}/seed"
        printf "plain\n" > "${work}/seed/plain.txt"
        printf "#!/bin/sh\n" > "${work}/seed/run.sh"; chmod 0755 "${work}/seed/run.sh"
        git -C "${work}/seed" add -A
        git -C "${work}/seed" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
            commit -qm fixture
        git -C "${work}/seed" push -q "${work}/origin.git" main
        mkdir -m 2770 "${area}"
        setfacl -m g:ai-ops:rwx "${area}"
        setfacl -d -m g:ai-ops:rwX "${area}"
        ( umask 077 && git clone -q --depth=1 -b main "${origin}" "${area}/control" )
        printf "control_root=%s\n" "$(stat -c %a "${area}/control")"
        clone_privately "${origin}" main "${area}/created" >/dev/null 2>&1
        printf "created_root=%s\n" "$(stat -c %a "${area}/created")"
        printf "created_file=%s\n" "$(stat -c %a "${area}/created/plain.txt")"
        printf "created_root_defaults=%s\n" "$(getfacl -p -c -- "${area}/created" | grep -c "^default:")"
        printf "created_root_mask=%s\n" "$(getfacl -p -c -- "${area}/created" | sed -n "s/^mask:://p")"
        printf "created_file_entries=%s\n" \
            "$(getfacl -p -c -- "${area}/created/plain.txt" | grep -cE "^(user|group):[^:]+:|^default:")"
        # The template the opening reads from the area: its default ACL, numeric, the entries joined by commas. This
        # area belongs to the operator, outside the clone area, so the reading would stop on its ai-ops entry; the merge
        # is what this case holds.
        template="$(LC_ALL=C getfacl -p -c -E -d -n -- "${area}" | paste -sd, -)"
        normalize_clone "${area}/control" "${template}" >/dev/null 2>&1
        normalize_clone "${area}/created" "${template}" >/dev/null 2>&1
        printf "created_plain_mask=%s\n" "$(getfacl -p -c -- "${area}/created/plain.txt" | sed -n "s/^mask:://p")"
        printf "created_run_mask=%s\n" "$(getfacl -p -c -- "${area}/created/run.sh" | sed -n "s/^mask:://p")"
        acl_tree() { ( cd "$1" && find . -print0 | sort -z | xargs -0 getfacl -p -- ); }
        control_tree="$(acl_tree "${area}/control")"; created_tree="$(acl_tree "${area}/created")"
        printf "control_named=%s\n" "$(grep -c "^group:ai-ops:" <<< "${control_tree}")"
        if [[ "${control_tree}" == "${created_tree}" ]]; then echo "trees=equal"; else
            echo "trees=differ"; diff <(echo "${control_tree}") <(echo "${created_tree}") | head -n 8 | sed "s/^/diff=/" || true
        fi
    '
    cp_out="$(call_script "${clone_privacy}" "${cp_work}" 2>&1)" || true
    cp_value() {
        local line
        while IFS= read -r line; do
            [[ "${line}" == "$1="* ]] && { printf '%s' "${line#*=}"; return 0; }
        done <<< "${cp_out}"
    }
    if [[ "$(cp_value control_root)" == *770 ]]; then
        pass "control: a umask-077 clone under the area's default ACL is group-accessible ($(cp_value control_root))"
    else
        fail "control: the umask-077 clone root is $(cp_value control_root), want 770 -- the fixture does not carry the area ACL"
    fi
    # The root keeps the access entries it inherited, masked by its 0700 create mode, and loses only its default ACL,
    # so the paths git creates inside take the umask.
    if [[ "$(cp_value created_root)" == *700 && "$(cp_value created_file)" == 600 \
            && "$(cp_value created_root_defaults)" == 0 && "$(cp_value created_root_mask)" == --- \
            && "$(cp_value created_file_entries)" == 0 ]]; then
        pass "clone_privately makes an owner-only root with no default ACL, and files with no named or default ACL entry"
    else
        fail "clone_privately: root $(cp_value created_root) with $(cp_value created_root_defaults) default entries and mask '$(cp_value created_root_mask)', file $(cp_value created_file) with $(cp_value created_file_entries) ACL entries"
    fi
    if [[ "$(cp_value trees)" == equal && "$(cp_value control_named)" -gt 0 ]]; then
        pass "normalize_clone opens a private clone to the ACL the area gives a clone created under it"
    else
        fail "normalize_clone: the opened trees $(cp_value trees) ($(sed -n 's/^diff=//p' <<< "${cp_out}" | tr '\n' '|' || true))"
    fi
    # The mask follows the owner execute bit, the rule ai-tools-setfacl applies to a claimed file: a data file rw-,
    # a script rwx.
    if [[ "$(cp_value created_plain_mask)" == rw- && "$(cp_value created_run_mask)" == rwx ]]; then
        pass "normalize_clone gives a data file the mask rw- and a script the mask rwx"
    else
        fail "normalize_clone: plain.txt mask '$(cp_value created_plain_mask)', run.sh mask '$(cp_value created_run_mask)' (want rw-, rwx)"
    fi
fi

# ── A clone made by an operator outside SANDBOX_GROUP ──────────────────────────────────────────
# The clone area is root:SANDBOX_GROUP and setgid, and the operator is not in that group. The kernel clears
# a directory's setgid bit on a mode or access-ACL change by a caller outside its group, so every step the operator runs
# over the root can drop it, and git then creates the tree in the operator's own group, where the agent's group bits
# do not reach. The section drives the clone stage by stage over a fixture area of that shape, with the root steps run
# as sandbox_finalize runs them, and prints each stage's owner, group and mode per path as NOTE lines, so a run
# against the code before a change and one after it compare as a table. The control is the defect's own step:
# `setfacl -b` on a fresh root, which must clear the bit for the fixture to show anything.
section "a clone made by an operator outside ${SANDBOX_GROUP} holds one group, through a push (unit)"
cg_setgid="/usr/local/libexec/ai-tools/ai-tools-setgid"; cg_setfacl="/usr/local/libexec/ai-tools/ai-tools-setfacl"
if (( EUID != 0 )) || ! command -v setfacl >/dev/null 2>&1 || ! getent group "${SANDBOX_GROUP}" >/dev/null 2>&1; then
    skip "a clone made outside ${SANDBOX_GROUP}" "needs root, setfacl and the ${SANDBOX_GROUP} group"
elif [[ " $(id -nG "${PROJECTS_USER}" 2>/dev/null) " == *" ${SANDBOX_GROUP} "* ]]; then
    skip "a clone made outside ${SANDBOX_GROUP}" \
        "${PROJECTS_USER} is in ${SANDBOX_GROUP}, so the kernel keeps the setgid bit for it and the fixture cannot show the defect"
else
    cg_work="${TESTDIR}/clone-group"; cg_area="${cg_work}/area"; cg_clone="${cg_area}/created"
    mkdir -p "${cg_area}"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cg_work}"; chmod 0755 "${cg_work}"
    chown "root:${SANDBOX_GROUP}" "${cg_area}"; chmod 2770 "${cg_area}"
    setfacl -m "u:${PROJECTS_USER}:rwx,d:u:${PROJECTS_USER}:rwx" "${cg_area}"
    # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
    cg_rows='
        cg_rows() {
            local rel
            for rel in . sub sub/nested.txt plain.txt .env .git .git/refs "$@"; do
                printf "row %s %s\n" "${rel}" "$(stat -c "%a %U:%G" -- "${args[0]}/${rel}" 2>/dev/null || printf "absent")"
            done
        }
    '
    cg_value() {
        local line
        while IFS= read -r line; do
            [[ "${line}" == "$2="* ]] && { printf '%s' "${line#*=}"; return 0; }
        done <<< "$1"
        return 0        # an absent word is an empty value, which the row reading it reports
    }
    # cg_table <stage> <output>: one NOTE per path the stage's script listed, and the rows in the global cg_row.
    declare -A cg_row=()
    cg_table() {
        local line rel state
        while IFS= read -r line; do
            [[ "${line}" == "row "* ]] || continue
            line="${line#row }"; rel="${line%% *}"; state="${line#* }"
            cg_row["$1:${rel}"]="${state}"
            note "clone state, $1" "${rel}: ${state}"
        done <<< "$2"
    }
    # Stage 1, as the operator: the control, then the private clone.
    # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
    cg_out="$(call_script "${cg_rows}"'
        work="${args[1]}"; area="${args[2]}"
        git init -q --bare "${work}/origin.git"
        git init -q -b main "${work}/seed"
        mkdir "${work}/seed/sub"
        printf "plain\n" > "${work}/seed/plain.txt"; printf "nested\n" > "${work}/seed/sub/nested.txt"
        printf "TOKEN=fixture\n" > "${work}/seed/.env"
        git -C "${work}/seed" add -A
        git -C "${work}/seed" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
            commit -qm fixture
        git -C "${work}/seed" push -q "${work}/origin.git" main
        mkdir -m 0700 "${area}/control" && setfacl -b -- "${area}/control"
        printf "control=%s\n" "$(stat -c %a "${area}/control")"
        clone_privately "file://${work}/origin.git" main "${args[0]}" >/dev/null 2>&1 || { echo "clone=failed"; exit 0; }
        printf "root_defaults=%s\n" "$(getfacl -p -c -- "${args[0]}" | grep -c "^default:")"
        printf "root_mask=%s\n" "$(getfacl -p -c -- "${args[0]}" | sed -n "s/^mask:://p")"
        cg_rows
    ' "${cg_clone}" "${cg_work}" "${cg_area}" 2>&1)" || true
    cg_control="$(cg_value "${cg_out}" control)"
    if [[ "${cg_control}" =~ ^[0-7]+$ ]] && (( ( 8#${cg_control} & 02000 ) == 0 )); then
        pass "control: setfacl -b by the operator clears the root's setgid bit (mode ${cg_control})"
    else
        fail "control: the root kept '${cg_control:-<unread>}' after the operator's setfacl -b -- the fixture does not reproduce the defect"
    fi
    if [[ "$(cg_value "${cg_out}" clone)" == failed ]]; then
        fail "clone_privately could not clone the fixture: ${cg_out//$'\n'/ | }"
    else
        cg_table "after clone_privately" "${cg_out}"
        cg_want="${PROJECTS_USER}:${SANDBOX_GROUP}"
        if [[ "${cg_row[after clone_privately:.]}" == "2700 ${cg_want}" && "${cg_row[after clone_privately:sub]}" == "2700 ${cg_want}" \
                && "${cg_row[after clone_privately:plain.txt]}" == "600 ${cg_want}" \
                && "$(cg_value "${cg_out}" root_defaults)" == 0 && "$(cg_value "${cg_out}" root_mask)" == --- ]]; then
            pass "clone_privately keeps the area's group and setgid bit, so git creates every path in ${SANDBOX_GROUP}, owner-only"
        else
            fail "clone_privately: root '${cg_row[after clone_privately:.]}', sub '${cg_row[after clone_privately:sub]}', plain.txt '${cg_row[after clone_privately:plain.txt]}', $(cg_value "${cg_out}" root_defaults) default entries, mask '$(cg_value "${cg_out}" root_mask)' (want 2700/2700/600 ${cg_want}, 0, ---)"
        fi
        # Stage 2: the gate's lock on the secret, as ai-tools-lockdown leaves it, then the operator's normalize.
        chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${cg_clone}/.env"; chmod 0600 "${cg_clone}/.env"
        # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
        cg_out="$(call_script "${cg_rows}"'
            _ai_tools__find_clone_opening_conflict "${args[0]}" "${args[0]}/.env" >/dev/null 2>&1 \
                || printf "opening=%s %s\n" "${CLONE_OPENING_KIND}" "${CLONE_OPENING_PATH}"
            normalize_clone "${args[0]}" "${CLONE_OPENING_TEMPLATE}" "${args[0]}/.env" >/dev/null 2>&1
            cg_rows
            rc=0; clone_access_ready "${args[0]}" >/dev/null 2>&1 || rc=$?
            printf "ready=%s\n" "${rc}"
        ' "${cg_clone}" 2>&1)" || true
        cg_table "after normalize_clone" "${cg_out}"
        if [[ -z "$(cg_value "${cg_out}" opening)" && "${cg_row[after normalize_clone:plain.txt]}" == "660 ${cg_want}" \
                && "$(cg_value "${cg_out}" ready)" == 1 ]]; then
            pass "the opening reads the clone clean, normalize_clone opens files in ${SANDBOX_GROUP}, and clone_access_ready reports the setgid bits its chmods clear"
        else
            fail "after normalize_clone: opening '$(cg_value "${cg_out}" opening)', plain.txt '${cg_row[after normalize_clone:plain.txt]}', read-back status '$(cg_value "${cg_out}" ready)' (want no stop, 660 ${cg_want}, 1)"
        fi
        # Stage 3: the root steps sandbox_finalize runs, against the clone's registry entry.
        if [[ ! -x "${cg_setgid}" || ! -x "${cg_setfacl}" ]]; then
            skip "the clone after the root steps" "ai-tools-setgid or ai-tools-setfacl is not installed"
        else
            mk_allowlist "@ ${cg_clone}"
            setsid "${cg_setgid}" "${cg_clone}" < /dev/null > /dev/null 2>&1 || true
            setsid "${cg_setfacl}" --with-git "${cg_clone}" < /dev/null > /dev/null 2>&1 || true
            # Stage 4, as the operator: a ref written as `git push` writes the remote-tracking ref, and a file created
            # in the tree afterwards.
            # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
            cg_out="$(call_script "${cg_rows}"'
                rc=0; clone_access_ready "${args[0]}" >/dev/null 2>&1 || rc=$?
                printf "ready=%s\n" "${rc}"
                git -C "${args[0]}" update-ref refs/remotes/origin/probe HEAD
                printf "later\n" > "${args[0]}/sub/later.txt"
                cg_rows .git/refs/remotes/origin/probe sub/later.txt
            ' "${cg_clone}" 2>&1)" || true
            cg_table "after the root steps and a push" "${cg_out}"
            cg_stage="after the root steps and a push"
            cg_dirs_ok=true
            for rel in . sub .git .git/refs; do
                [[ "${cg_row[${cg_stage}:${rel}]}" == 2770\ "${cg_want}" ]] || cg_dirs_ok=false
            done
            if ${cg_dirs_ok} && [[ "$(cg_value "${cg_out}" ready)" == 0 ]]; then
                pass "the root steps leave every directory, .git included, 2770 in ${SANDBOX_GROUP}, and the read-back passes"
            else
                fail "after the root steps: . '${cg_row[${cg_stage}:.]}', sub '${cg_row[${cg_stage}:sub]}', .git '${cg_row[${cg_stage}:.git]}', .git/refs '${cg_row[${cg_stage}:.git/refs]}', read-back '$(cg_value "${cg_out}" ready)'"
            fi
            if [[ "${cg_row[${cg_stage}:.env]}" == "600 ${PROJECTS_USER}:${PROJECTS_GROUP}" ]]; then
                pass "the locked secret stays 600 in the operator's group through the root steps"
            else
                fail "the locked secret after the root steps is '${cg_row[${cg_stage}:.env]}'"
            fi
            cg_probe="${cg_row[${cg_stage}:.git/refs/remotes/origin/probe]}"; cg_later="${cg_row[${cg_stage}:sub/later.txt]}"
            if [[ "${cg_probe}" == *" ${cg_want}" && "${cg_later}" == *" ${cg_want}" ]]; then
                pass "a ref the operator's push writes and a file created later are born in ${SANDBOX_GROUP}"
            else
                fail "born after the root steps: the ref '${cg_probe}', the later file '${cg_later}' (want group ${SANDBOX_GROUP})"
            fi
            cg_reads=""
            for rel in plain.txt sub/later.txt .git/refs/remotes/origin/probe .env; do
                if as_sandbox test -r "${cg_clone}/${rel}" >/dev/null 2>&1; then cg_reads+="${rel}=yes "; else cg_reads+="${rel}=no "; fi
            done
            if [[ "${cg_reads}" == "plain.txt=yes sub/later.txt=yes .git/refs/remotes/origin/probe=yes .env=no " ]]; then
                pass "the agent reads the clone's files, the later file and the pushed ref, and not the locked secret"
            else
                fail "what the agent reads after a push: ${cg_reads}"
            fi
        fi
    fi
fi

# ── A fresh clone in the real clone area ──────────────────────────────────────────────────────
# Clone opening stops on a path in a group other than SANDBOX_GROUP, so a fresh clone has to hold that group throughout
# from the private clone on: the area's setgid bit gives the root the group and clone_privately keeps the bit, and git
# creates every path under it. This reads it where the layout installs the area, with the ACL the layout gives it,
# directly after clone_privately and ahead of the gate, as the operator outside SANDBOX_GROUP runs it. git runs
# with neither the operator's nor the system's configuration, since a `core.sharedRepository` there makes git change
# modes under .git and can leave later paths in the operator's group; the row holds for git's default configuration.
# The control is the same read over the clone with one file moved to the operator's own group, which it must name.
section "a fresh clone in the clone area holds ${SANDBOX_GROUP} on every path ahead of the gate (unit)"
fc_area=/var/opt/ai-tools/sandbox-projects
if (( EUID != 0 )) || ! getent group "${SANDBOX_GROUP}" >/dev/null 2>&1; then
    skip "a fresh clone in the clone area" "needs root and the ${SANDBOX_GROUP} group"
elif [[ ! -d "${fc_area}" ]]; then
    skip "a fresh clone in the clone area" "no clone area at ${fc_area}"
elif ! runuser -u "${PROJECTS_USER}" -- test -w "${fc_area}"; then
    skip "a fresh clone in the clone area" "${PROJECTS_USER} does not write ${fc_area}: not in ai-ops on this host"
elif [[ " $(id -nG "${PROJECTS_USER}" 2>/dev/null) " == *" ${SANDBOX_GROUP} "* ]]; then
    skip "a fresh clone in the clone area" \
        "${PROJECTS_USER} is in ${SANDBOX_GROUP}, so a path in that group does not show the clone keeps it"
else
    fc_work="${TESTDIR}/fresh-clone"; mkdir -p "${fc_work}"
    chown "${PROJECTS_USER}:${PROJECTS_GROUP}" "${fc_work}"; chmod 0755 "${fc_work}"
    fc_clone="${fc_area}/$(ai_test_name fresh-clone)"
    _cleanup+=("${fc_clone}")
    # The paths outside SANDBOX_GROUP, one per line, then the count of every path read, from one walk as root.
    fc_read() {
        local stray count
        stray="$(find "${fc_clone}" -xdev ! -group "${SANDBOX_GROUP}" -print 2>/dev/null)" || return 1
        count="$(find "${fc_clone}" -xdev -print 2>/dev/null | wc -l)" || return 1
        printf '%s\ncount=%s\n' "${stray}" "${count}"
    }
    # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
    fc_out="$(call_script '
        export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
        work="${args[1]}"
        git init -q --bare "${work}/origin.git"
        git init -q -b main "${work}/seed"
        mkdir -p "${work}/seed/sub/deeper"
        printf "plain\n" > "${work}/seed/plain.txt"; printf "nested\n" > "${work}/seed/sub/deeper/nested.txt"
        printf "#!/bin/sh\n" > "${work}/seed/run.sh"; chmod 0755 "${work}/seed/run.sh"
        git -C "${work}/seed" add -A
        git -C "${work}/seed" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
            commit -qm fixture
        git -C "${work}/seed" push -q "${work}/origin.git" main
        clone_privately "file://${work}/origin.git" main "${args[0]}" >/dev/null 2>&1 || { echo "clone=failed"; exit 0; }
        echo "clone=done"
    ' "${fc_clone}" "${fc_work}" 2>&1)" || true
    if [[ "${fc_out}" != *clone=done* || ! -f "${fc_clone}/.git/HEAD" || ! -f "${fc_clone}/sub/deeper/nested.txt" ]]; then
        fail "clone_privately could not clone the fixture into ${fc_area}: $(_san "${fc_out//$'\n'/ | }")"
    elif ! fc_state="$(fc_read)"; then
        fail "the clone in ${fc_area} could not be read for its groups"
    else
        fc_count="${fc_state##*count=}"; fc_stray="${fc_state%count=*}"; fc_stray="${fc_stray%$'\n'}"
        note "fresh clone" "$(stat -c '%a %U:%G' -- "${fc_clone}"), ${fc_count} paths read"
        if [[ -z "${fc_stray}" ]] && (( fc_count >= 12 )); then
            pass "every path of a fresh clone in ${fc_area}, .git included, is in ${SANDBOX_GROUP} ahead of the gate (${fc_count} paths)"
        else
            fail "a fresh clone in ${fc_area}: ${fc_count} paths read, outside ${SANDBOX_GROUP}: $(_san "${fc_stray//$'\n'/ | }")"
        fi
        # The opening's own reading over the same clone, with the clone area's default ACL as the layout installs it:
        # clean while every path is in the sandbox group, and stopped at the one path moved to the operator's group.
        # shellcheck disable=SC2016  # the script runs inside the sourced CLI's shell; its expansions are that shell's
        fc_opening='rc=0; _ai_tools__find_clone_opening_conflict "${args[0]}" >/dev/null 2>&1 || rc=$?
            printf "rc=%s kind=%s path=%s\n" "${rc}" "${CLONE_OPENING_KIND}" "${CLONE_OPENING_PATH}"'
        fc_before="$(call_script "${fc_opening}" "${fc_clone}" 2>/dev/null || true)"
        runuser -u "${PROJECTS_USER}" -- chgrp -- "${PROJECTS_GROUP}" "${fc_clone}/plain.txt"
        fc_state="$(fc_read)" || fc_state=""
        if [[ "${fc_state%count=*}" == "${fc_clone}/plain.txt"$'\n' ]]; then
            pass "control: the read names a path the operator moved to ${PROJECTS_GROUP}, and that path alone"
        else
            fail "control: the read over a path moved to ${PROJECTS_GROUP} gave $(_san "${fc_state//$'\n'/ | }")"
        fi
        fc_after="$(call_script "${fc_opening}" "${fc_clone}" 2>/dev/null || true)"
        if [[ "${fc_before}" == "rc=0 kind= path=" && "${fc_after}" == "rc=1 kind=group path=${fc_clone}/plain.txt" ]]; then
            pass "the opening reads the fresh clone clean under the area's ACL, and stops at the path moved to ${PROJECTS_GROUP}"
        else
            fail "the opening over the fresh clone: before '${fc_before:-<none>}', after '${fc_after:-<none>}'"
        fi
    fi
fi


section "_ai_tools__is_secret_drift_path: the claim's [secret] mark reads the '!' exemptions (unit)"
# The mark the owner-side read puts on a drift path: a path under a secret-named directory, or secret-named itself, is
# marked, and one a '!' line exempts, or that sits under an exempt directory, is not. Driven over the operator's own
# file shape through the loader's file hook; the unmarked plain path is the control that the mark is not on every path.
mark_root="${TESTDIR}/mark-root"; mkdir -p "${mark_root}"
mark_patterns="${TESTDIR}/mark-patterns"
printf '.env*\nsecrets\n!%s/fixtures\n' "${mark_root}" > "${mark_patterns}"
chown -R "${PROJECTS_USER}:${PROJECTS_GROUP}" "${mark_root}" "${mark_patterns}"
# shellcheck disable=SC2016  # the $N and the expansions are for the sourced CLI's shell, not this one
mark_result="$(call_script '
    source "${SECRET_PATTERNS_LIB}" && AI_TOOLS_SECRET_PATTERNS_FILE="${args[0]}" ai_tools_secret_patterns__load || exit 98
    for p in .env secrets/notes.md fixtures/.env fixtures/secrets/key.txt src/main.c; do
        if _ai_tools__is_secret_drift_path "${args[1]}" "${args[1]}/${p}"; then echo "marked ${p}"; else echo "open ${p}"; fi
    done' "${mark_patterns}" "${mark_root}" 2>&1)" || true
mark_want=$'marked .env\nmarked secrets/notes.md\nopen fixtures/.env\nopen fixtures/secrets/key.txt\nopen src/main.c'
if [[ "${mark_result}" == "${mark_want}" ]]; then
    pass "a path under a secret-named directory is marked, and one under a '!' line is not"
else
    fail "the [secret] mark over a '!' line: $(_san "${mark_result//$'\n'/|}") (want ${mark_want//$'\n'/|})"
fi

finish
