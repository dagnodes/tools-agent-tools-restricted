---
paths:
  - "src/usr/local/lib/ai-tools/safe-paths.lib.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-chown.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-reclaim.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-setgid.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-setfacl.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-unclaim.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-lockdown.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-secrets.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-relabel.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-allowlist.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-safedir.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-launcher-symlink.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-stop.sh"
---

# Protected-paths backstop

`safe-paths.lib.sh` is the single source of truth for the system directories the elevated ai-tools operations refuse
to act on, plus the guard that enforces it. The project registry authorizes wherever it points, so a system directory
added to `~/.config/ai-tools/project-registry` by mistake (or passed straight to a helper) would let a recursive
chown/setgid/setfacl/relabel rewrite it. This list is the independent backstop: every elevated operation refuses
a protected target regardless of the registry, before acting, so a misconfigured registry cannot turn a system tree
into a claim target.

## Matching: exact or ancestor

A target is protected when its resolved real path **equals** a list entry or **contains** one (is an ancestor, e.g.
`/`). A **user home root** (a direct child of `/home`) is additionally protected exactly: a whole home as a claim
or sweep target would hand the agent every dotfile and key in it (`~/.ssh`, `~/.gnupg`, …). Descendants pass, so a real
project nested under an operator home (`/home/<user>/<proj>`) or a sandbox clone
(`/var/opt/ai-tools/sandbox-projects/<repo>`) is unaffected — those are the trees the helpers act on. The boundary
catches a *whole* system directory being claimed or swept, which requires the target to be (or contain) the system tree;
a deeper or glob-expanded path *inside* a protected tree is covered instead by each helper's owner-guard, which acts
only on agent- or operator-owned paths and never the root-owned files that fill a system directory
([ownership-and-hooks](ownership-and-hooks.rule.md), [cli](cli.rule.md)).

The list (`AI_TOOLS_SAFE_PATHS__PROTECTED_PATHS`) covers the FHS system roots — `/`, the usrmerge symlinks and `/usr`
tree, `/etc`, `/var`, `/boot`, `/root`, `/home` (with each home root matched by the home-root rule; projects inside
a home pass), `/srv`, `/opt` and `/opt/ai-tools` (the control plane), the `/dev`/`/proc`/`/sys`/`/run`
pseudo-filesystems, the `/mnt`/`/media` mount points, and `/tmp`/`/lost+found`. The paths under the sandbox's own
working areas — `/opt/ai-tools`, itself a listed entry, and `/var/opt/ai-tools/sandbox-projects` — are reached
as *descendants* of listed entries, so they work without a carve-out.

## Two functions, plus a narrower third

- `ai_tools_safe_paths__match_protected_path <abspath>` — the pure predicate: prints the matching entry and returns 0
  when protected, 1 otherwise. Normalizes a trailing slash.
- `ai_tools_safe_paths__assert_safe_target <path> [op-label]` — the guard the consumers call: resolves the path
  (`realpath -m`, falling back to the raw argument so an unresolvable path is still matched), and on a protected target
  emits a framed refusal (a `msg.lib` box on a terminal, plain lines otherwise; see [messaging](messaging.rule.md)),
  logs it at `WARNING`, and returns non-zero so the caller aborts before acting. A safe target returns 0 silently.

### `ai_tools_safe_paths__is_traverse_grant_allowed <path> <owner>` — the traverse-grant rule

A second predicate, for a strictly weaker operation, single-sourced here and used by `confirm_ancestor_traversal`
(via `grantable_ancestor`) and by both new project verbs through it. It returns 0 when `<path>` is a directory `<owner>`
holds and it either does not match any protected path **or** matches only as `<owner>`'s own home root — resolved
from `getent`, so a path that merely looks like `/home/<name>` is not accepted on its shape. Every system directory,
`/home` itself, and any other account's home root stay refused, as does a missing path, a non-directory, or an unnamed
owner.

**This does not weaken the backstop; it sits beside it.** The two vet different operations, and the size
of the operation is the whole justification. A claim, an unclaim, a lockdown or an elevated walk rewrites group, mode
and ACLs across a **tree**, and `ai_tools_safe_paths__match_protected_path` still refuses a home root as the target
of any of them. A traverse grant is one `u:SANDBOX_USER:--x` entry on **one directory**: search permission
on that directory alone, which permits traversal and neither a listing of it nor any access to the files inside,
whose own modes and ACLs still decide — and the sandbox account is neither their owner nor in their group. Reusing
the target backstop for it made every project at `/home/<user>/<proj>` report permanently unreachable, with a sandbox
clone the only way in.

The grant therefore creates a **condition**, not exposure: it makes already-world-readable entries *reachable*.
Under `umask 077` that set is empty; under the RHEL default `022` it is the `644` skel files and anything else written
world-readable. Which of those a host is has a one-line answer, so the prompt states the condition and names
`find <home> -maxdepth 1 -perm -o+r` rather than asserting either outcome. The prompt is default-NO, is not pre-answered
by `AI_TOOLS_ASSUME_YES` or by a verb's `-y`, and a run with no terminal declines and prints the `setfacl` commands (see
[cli](cli.rule.md), [messaging](messaging.rule.md)).

### `ai_tools_safe_paths__is_pinned_fd_at_path <fd> <path>` — the pinned inode is the one at the authorized path <a id="ref-section-u5h4"></a>

Every elevated helper that changes a path — `ai-tools-chown`, `-setgid`, `-setfacl`, `-lockdown`, `-secrets`
and `-unclaim` — pins the inode with an open descriptor, re-reads identity, owner and type from the descriptor,
and mutates through `/proc/self/fd`. The sandbox account is a group-writer on the tree, so it can rename a directory
aside and plant a symlink of its name at any instant, and it can start the setgid pass itself through the handback
client. The identity comparison catches a swapped leaf and not a swapped ancestor, so each helper also requires
the kernel's own name for the pinned inode to equal the path it authorized, through this predicate, called
after the identity check and before the owner guard; the predicate's doc comment holds the mechanism. Each call site
takes a non-zero status as a refusal, so a library that loads without defining it refuses the path the same way.
Where a walk of `ai-tools-setfacl` or `ai-tools-setgid` could not pin a path it listed, it asks
`ai_tools_safe_paths__is_path_absent`, which returns 0 for an `lstat` failing ENOENT or ENOTDIR alone: a path gone since
the listing is passed over, and every other failure is a write that did not take, counted
([ownership-and-hooks](ownership-and-hooks.rule.md)).

`ai_tools_safe_paths__open_pinned_path` is that sequence as one function, which `ai-tools-lockdown`
and `ai-tools-secrets` take their pin from; `ai-tools-chown`, `-setgid`, `-setfacl` and `-unclaim` keep sequences
of their own. It refuses a type other than a regular file or a directory before its open, and a regular file whose link
count differs between the path and the descriptor after it, and it takes an identity the caller recorded when it listed
the path, so a command that lists and then asks applies to the inode it listed and skips one put at the name since.
A FIFO put at the name between its type read and its open blocks that open, the residual every open of a name
the sandbox account can replace carries. Its doc comment holds the fields it hands back.

The guarantee has a runtime half alone: creating the symlink is reachable by design — the agent co-writes the tree —
so no boundary probe asserts the state is unreachable. `tests/unit/safe-paths.sh` drives the predicate, with a control
showing the identity reads agreeing on the outside inode, and the shared pin under an identity that differs
and through a symlinked ancestor; each helper's unit file drives its pinned-descriptor function on the swapped state
([tests](tests.rule.md)).

### `ai_tools_safe_paths__find_operator_config_overlap <path> [<operator>...]` — the operator-configuration reading <a id="ref-section-u8s7"></a>

An enrolled operator's `~/.config/ai-tools` holds the project registry and the secret patterns the root helpers read
as trusted input, and root relabels it by path, so a project does not overlap it: the path is not the directory,
does not sit in it and does not hold it. Root reads that input through the written path, so the project is also
not, and does not hold, an entry the path's resolution meets -- each component from `/` down to `ai-tools`, and each
component of a link target on the way -- read at its own location without following its own link: a project holding
a link there could replace it, wherever the link points. The reader walks the path component by component, as path
resolution does, to collect those entries and the directory they end at. It answers that over the operators `OPERATORS`
names and each name its caller adds, with a record and one of three statuses, overlap, none, or a reading
that is not known; its doc comment holds the record. `ai_tools_safe_paths__assert_outside_operator_config` refuses
the first and the third.

**Every way the reading can fail is a reading that is not known, and a refusal**: an `operator.conf` that does not read
as a list, `conf.lib.sh` not loaded, a lookup that fails for any reason but an absent name, a home
that is not an absolute path, and a directory that does not resolve. A name the account database does not hold
has no directory and is passed over. **How far a home reads is the caller's own capability**, read where the path is
resolved: the walk reads each entry with `readlink`, whose errno tells an entry that exists and is not a link
from an absent one without a `getattr` on it, and takes the rest as written past an absent one. A caller other than root
takes the rest as written past a permission denial too, so it reads a home it cannot enter as written
and does not follow a link inside it. That is the claim CLI's reading, made as the invoker, and refusing
where the invoker cannot enter a home would refuse every `--for` claim into a private home, the case `--for` exists for.
Root refuses on that reading, which is the handback domain's for a link under `config_home_t` or `user_home_t`
under the shipped policy, and every caller refuses on each other one: a component under a non-directory, more than 40
links, and a `readlink` that did not run, told apart by its exit status, since a blocked executable's message also ends
in `Permission denied`.

The overlap, the operator list and the account lookup are the claim CLI's codes, cited where a helper reports them;
the directory that does not resolve is this library's. Which consumers refuse on it is in [Where the guard
runs](#where-the-guard-runs).

## Where the guard runs

Two layers, both fail-closed:

- **Front line** — the launch gates every agent's wrapper runs (`launch-wrapper.lib.sh`) refuse to *launch* a session
  in a protected CWD, and `atr projects claim` (`cmd_project_claim`), `projects create` (`cmd_project_create`),
  `projects remove` (`cmd_project_remove`) and `projects unclaim` (`cmd_project_unclaim`) each refuse a protected
  directory as their target, so a mis-entered allowlist neither starts a session nor claims/unclaims a system tree
  where the handback would act. Unclaim guards each *modification target* (in ancestor mode the search root may be
  a protected path such as `/home` while the projects nested under it are not). Its `--force` flag does **not** reach
  this guard: `--force` overrides *allowlist membership only*, and is itself gated on the target carrying the on-disk
  ai-tools fingerprint, so a protected system directory is refused in both modes. A protected path
  can never legitimately be a claimed project, so the only cleanup a stray hand-edited entry needs is a registry/label
  edit, which `ai-tools projects list` reports. `projects create` asserts on the directory it would make, which is
  the whole surface there since only the final component is ever created: it refuses a create that would *manufacture*
  a protected directory (`/efi` or `/lost+found` on a host without one). It does not refuse a project nested *inside*
  a protected tree — descendants pass by design, exactly as for a claim, or no project under a home would work.
  The clone verbs — `projects push`, and `projects remove` pointed at a clone — add a second front-line
  for the destructive `rm -rf`: `require_sandbox_clone_shape` calls the backstop **and** requires a direct child
  of `SANDBOX_ROOT` held by the acting owner or the invoker, with a `.git` directory holding a `HEAD` file,
  so the shared clone-area root — a *descendant* of the protected `/var`, hence not caught by the backstop alone —
  is never a removal target.
- **Last line** — `ai-tools-{chown,reclaim,setgid,setfacl,unclaim,lockdown,secrets,relabel,allowlist,launcher-symlink}`
  and the add form of `ai-tools-safedir` each call the guard right after resolving their canonical target, before any
  mutation. The walkers (`reclaim`, `setgid`, `setfacl`, `unclaim`) refuse the whole pass at the project root,
  before descending. `ai-tools-safedir --remove` does not call it: it edits the git trust list alone and only narrows
  it, so an entry naming a protected path stays removable, and `ai-tools-launcher-symlink --remove` checks the directory
  holding the link, since it unlinks the link and does not act on what the link names.

- **The operator-configuration reading** — the helpers that register a project for another operator or grant the agent
  access to a tree refuse an overlap, and a reading that is not known,
  from `ai_tools_safe_paths__assert_outside_operator_config`, beside the backstop and before their first write:
  `ai-tools-allowlist --add` and `--enable`, after the backstop and ahead of the edit, exit `1` with the registry
  byte-identical, and on a `--for` claim that edit precedes every write the claim makes; `ai-tools-setfacl`,
  `ai-tools-setgid` and `ai-tools-relabel` in the label direction refuse the whole pass beside the backstop, ahead
  of the owner resolution, with exit `3` and the tree as it was; `ai-tools-secrets unlock` refuses each named path
  beside the backstop, with exit `3` and no path changed; and `ai-tools-safedir`'s add form, whose entry has the agent's
  git trust the tree, refuses the same way with the trust list as it was. On a plain claim the operator's own registry
  line is written ahead of the first of them, so a refusal there leaves that line and no grant, and the claim ends as it
  does for any failed root step ([cli](cli.rule.md)); the session-start normalization ignores the setgid helper's
  status, so the session starts and the tree keeps its group. A helper that takes access away -- `ai-tools-lockdown`,
  `-unclaim`, `-reclaim`, `-chown`, `ai-tools-secrets lock`, `ai-tools-relabel --remove`, `ai-tools-safedir --remove`,
  and the allowlist's `--remove`, `--disable` and `--print` -- does not read it: an unclaim is the way out of a tree
  that overlaps.

Refusal exits `3` in the helpers (distinct from usage `2` and the silent skips) and `1` in the launch wrapper (matching
its `die`), and a load failure in the launch wrapper takes the same `1`. In a root helper a library that loads
without the guard takes the `3` at the call site, apart from `ai-tools-allowlist`, which exits `1` under `MSG-E8H6`;
a library that does not load ends the helper at the failed `source`'s status, `1`.

**`ai-tools-stop` is not a consumer, and the reason is instructive.** It does not take a path at all: what it terminates
is decided by cgroup-slice membership, so there is no caller-supplied path to vet and the library is not loaded
([ref-section-r5r9](stop.rule.md#ref-section-r5r9)). A helper comes into scope here by *taking an argument that names
a path*, which is the same rule that keeps the `dotnet` admin command out: its targets are fixed literals compiled
into it, so it has no caller-supplied path to vet.

## Load failure fails closed

Every consumer of this backstop *gates* on it and therefore requires the library; none installs a fail-open stub,
so the protected-path check is in force whenever a consumer runs. Such a consumer that cannot load the library refuses
rather than continue with the check absent — a broken or mis-permissioned install yields a refusal, not an unguarded
operation. Two forms:

- **User-facing entry points (`launch-wrapper.lib.sh` for every agent's wrapper, `ai-tools`)** source the library
  and verify its guard functions are defined; on failure they log to journald and print a framed notice naming
  the likely cause (an untraversable lib dir, a missing or unreadable lib), then exit (`1` for the wrapper's `die`, `3`
  for the CLI), so an operator reads why the launch or claim stopped. A wrapper's own inline check is for the gate
  library that carries this one: it refuses the same way when that library will not load or lacks the functions it calls
  ([launch](launch.rule.md)), so the chain fails closed at whichever link is missing.
- **Root helpers** bare-`source` the library under `set -e`: an unreadable lib aborts the helper, with bash writing
  the path and reason to stderr (journald captures it for a daemon-invoked helper), and a lib that loads
  without defining the guard is refused at the call site (`ai_tools_safe_paths__assert_safe_target … || exit 3`),
  or in `ai-tools-allowlist` by a `declare -F` check after the `source` (`MSG-E8H6`, exit `1`).

The load-or-die check is inline at each entry point because the guard against a missing library cannot itself live
in a shared library — loading that library has the same failure mode. The rationale is single-sourced here, and each
consumer carries a one-line pointer to it.

## Design notes

- **Deployed `644 root:root`**, world-readable like `msg.lib.sh`/`log.lib.sh`: the operator wrapper, the CLI,
  and the root helpers read one list; it does not carry any secrets. The lib directory `/usr/local/lib/ai-tools` is
  `0751 root:SANDBOX_GROUP`, so an operator who is not a `SANDBOX_GROUP` member (the multi-operator default) traverses
  in to source the `644` libs by path without listing the directory — the world-execute bit is what makes
  the world-readable guarantee hold for that operator. Every library in that directory takes the same `644`, since each
  carries shipped logic or a general list; root-only write is what protects them, not the read bit (see
  [secret-handling](secret-handling.rule.md)).
- **Sourced, not executed**, so every consumer shares one list and one matcher — the same single-source pattern
  as `skip-dirs.lib.sh`.
- **`msg.lib` is required from within the library** (a bare `source`, no fallback): the refusal renders through it,
  and it is a required dependency everywhere (see [messaging](messaging.rule.md)). A missing `msg.lib` fails this
  library's own load, so the consumer's fail-closed handling takes over; `msg.lib`'s include guard makes
  the wrapper/CLI's own earlier source plus this one a single load.
