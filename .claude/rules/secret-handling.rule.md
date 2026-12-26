---
paths:
  - "src/usr/local/libexec/ai-tools/ai-tools-lockdown.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-secrets.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-chown.sh"
  - "src/usr/local/lib/ai-tools/secret-patterns.lib.sh"
  - "src/usr/local/lib/ai-tools/owner-only.lib.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-setfacl.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-setgid.sh"
  - "src/usr/local/libexec/ai-tools/ai-tools-unclaim.sh"
  - "src/usr/share/ai-tools/secret-patterns"
---

# Secret-named file handling

Two consumers classify paths against one shared set and revoke `SANDBOX_USER`'s read: `ai-tools-chown` reactively
(per agent-written path, see [ownership-and-hooks](ownership-and-hooks.rule.md)) and `ai-tools-lockdown` proactively
(over a whole project). `ai-tools-secrets` locks and opens the paths an operator names, with the same lock and the same
set ([The lock and unlock of named paths](#the-lock-and-unlock-of-named-paths-ai-tools-secrets)). A path is secret-named
when its basename matches a pattern of the set and no `!` line of the set exempts it ([Shared secret-pattern
set](#shared-secret-pattern-set-one-source-one-matcher)).

## Reactive: `ai-tools-chown`
A secret-named file the agent wrote is breached. `ai-tools-chown` classifies the canonical path against the shared set
(`.env`, `*.key`, `*.pem`, `id_rsa`, `id_ed25519`, `kubeconfig`, `*.jks`, `.pgpass`, the name-anchored .NET config
patterns, …) and chowns a match (when `SANDBOX_USER`-owned, per the agent-written-paths rule) to `<you>:<you> 600`,
whatever mode the agent wrote, so `SANDBOX_USER` — neither owner nor group member — cannot read the contents. A matching
directory is handed back shared like any directory the agent creates, since the session goes on writing into it; sealing
one is the operator's act, `ai-tools-lockdown` run by `atr projects lockdown` or the claim's secret gate. `<you>` is
the operator that owns the path: `ai-tools-chown` resolves it per path via `operator.lib.sh`
(`ai_tools_operator__resolve_owner`) and loads that operator's pattern set, so a secret returns to its project's
operator, where only that operator can read it. It writes a NOTICE to stderr, which claude-code's `PostToolUse` hook
hands the model as context beside the tool result ([ownership-and-hooks](ownership-and-hooks.rule.md) states the route),
and, at `WARNING` level, to the operation log (`/var/log/ai-tools/chown.log` and journald; see
[logging](logging.rule.md)).

The revocation applies to an open made after it. The kernel checks owner and mode when a file is opened, so a descriptor
a session process opened before the handback keeps reading and writing the file; the quarantine responds to an exposure
that has already happened, which is why the NOTICE says to rotate the secret, and a credential kept outside
the agent-writable tree is the control that prevents one.

This revokes read only. `SANDBOX_USER` is a group-writer on the project dir (not its owner), so it can still
unlink/replace the path; a replacement is agent-written and re-triggers the same handling, and the audit log is
root-owned. A project-wide sticky bit does not apply: `SANDBOX_USER` is a group-writer and handed-back files are
`<you>`-owned, so it would block the agent's atomic-rename re-edits. To prevent unlink/replace of the operator's own
secrets, place them in a dir the agent cannot write (`700 <you>:<you>`, what `atr projects secrets lock` makes
of a directory) and `!`-exclude it — the allowlist is not a read boundary.

<a id="ref-definition-e3h3"></a>**Owner-only seal**

A path whose mode grants neither group nor other bits (`0600`, `0700`) is the operator's standing seal. The claim-side
walks (`ai-tools-setfacl`, `ai-tools-setgid`) and the re-claim scans leave such a path as it is — no ACL entry,
no default ACL, no mask recalculation, mode bits untouched — and a sealed directory takes its subtree with it; the skip
count is reported, and a project root at such a mode is refused by the claim before its first write
([cli](cli.rule.md)): the claim does not add a grant under the seal, and no session starts in an owner-only directory,
whichever account owns it. The unclaim walks a sealed path like any other, clearing its ACL, regrouping it and removing
group write and a directory's setgid bit, which leaves its mode bits owner-only. `atr projects secrets unlock` is
how a path opts in: it lists the path and asks once, with a default of no and no option that answers the question ([The
lock and unlock of named paths](#the-lock-and-unlock-of-named-paths-ai-tools-secrets)). Granting it would not keep it
protective: `setfacl -m` recalculates the mask to cover the entries it adds, so a `700` directory would come back
`0770`, with write on it and the ability to unlink the secrets inside. Every walk also **strips** the sandbox residue
such a path inherited at creation — the project group, the setgid bit and the default ACL — rather than merely skipping
it, since a later `chmod 700` masks that residue and does not remove it, and widening the mode later would re-activate
the grant over everything already inside. `owner-only.lib.sh` is the reference for which paths are sealed,
what the strip removes, and why a numeric `chmod` and a default ACL leave the residue in place. A `!`-exclusion is
the stronger form: an excluded subtree is skipped by every walk whatever its mode.

## Shared secret-pattern set (one source, one matcher) <a id="ref-section-h4j6"></a>

**The file.** The patterns live in `~/.config/ai-tools/secret-patterns` (`<you>:<you> 600`, inside the `700`
`~/.config/ai-tools`), beside `~/.config/ai-tools/project-registry` and owned the same way: the operator edits it,
`SANDBOX_USER` — neither its owner nor in its group, and unable to enter the directory — can neither read nor write it,
and the root helpers read it on the operator's behalf, so the agent cannot weaken its own secret classification.
`atr admin operators add` seeds it with the header alone — what the file is, the replace rule and the shipped file
to copy the baseline from, an example line and `ai-tools-secret-patterns(5)`, the page that holds the reference
([providers](providers.rule.md) states why a seeded header is a pointer) — so the baseline stays in force and each
upgrade's additions reach that operator until they write a pattern of their own.

**The library.** Every component that classifies a path sources `/usr/local/lib/ai-tools/secret-patterns.lib.sh`
(`644 root:root`, in a directory `SANDBOX_USER` cannot write) for one loader and one classifier over that file,
so no two of them drift apart. Its built-in list is the **public baseline** — the credential names software writes
in general — and ships in the source repo, so read is open: the installed copy holds only what is already published.
Root-only **write** is the boundary, since an agent that could edit the matcher would decide its own classification;
`tests/boundary/access.sh` asserts that as the agent. `ai-tools-chown` reads it from `ai_tools_handback_t` (inherited
from the handback daemon, no transition), which the policy grants `libs_read_lib_files` for the `lib_t`-labelled
library. The baseline is incomplete by construction, since it tracks conventions that keep appearing:
a deployment-specific name belongs in the operator's file, alongside the baseline entries they still want, appended
from the shipped file, and a general one missing from the baseline goes upstream, since the library is rpm-owned
and not `%config`, so an edit there is lost on upgrade.

**The shipped file.** `/usr/share/ai-tools/secret-patterns` (`644 root:root`, in `ai-tools-base` with the library)
carries the shipped set in the grammar of the operator's file, one entry to a line under a `#` header that reads
the same once appended to that file, so an operator keeps the baseline by appending it to their own. The loader
does not read it, so it is not an input to any classification and does not add a refusal.
`tests/unit/secret-patterns.sh` loads it as an operator's file and holds the set it publishes equal to the library's
array, so a change to the shipped set edits both in one commit. A copy holds the entries of the release it was made
from, and an entry a later release adds is among the lines the drift line counts as dropped. `tests/boundary/access.sh`
holds the file and its directory unwritable for the sandbox account, since a line placed there would reach the next file
an operator writes from it.

**The grammar.** A line, trimmed, is blank or a whole-line `#` comment, an exemption (it opens with `!`), or a pattern.
A pattern is taken literally, a basename glob matched case-insensitively. An exemption is read with the project
registry's parser for a `!` line (`ai_tools_conf__parse_exclusion_line`), so a path takes one quote layer and the line
may end in a comment, and it covers its path and every path under it, matched case-sensitively
(`ai_tools_conf__find_covering_path`). Its path is absolute: one file serves every project of its operator. A path
holding a glob character is matched as written against the path and each of its ancestors, `*` spanning `/`; a glob-free
one is resolved once at load and matches by its real path alone, since every consumer hands the classifier a canonical
path and an exemption grants access, and it is compared as a path, so no character of the real path is read
as a pattern. The resolution follows a symbolic link only where the sandbox account can neither remove, replace nor move
it (`ai_tools_conf__resolve_exclusion_path`, which reads a registry exclusion the same way).
`ai_tools_secret_patterns__is_secret_path` returns 0 for a path whose basename matches a pattern and that no exemption
covers, 1 for every other path, and a status that is neither where the match fails, which every consumer refuses
the path or the run on. The shipped set carries two exemptions, `!/*/node_modules` and `!/*/lib/python*/site-packages`,
for the package trees a registry publishes, whose files carry names the patterns match. Each covers every directory its
glob matches, whoever wrote what is under it, so an operator's credential kept there is not sealed; a file that replaces
the set seals it with a pattern matching its name and without the line. A venv's own root is not covered, since
`!/*/env` would exempt every `env` directory.

**The file is validated whole, and it replaces the baseline.** `ai_tools_secret_patterns__load` builds the file's path
from the resolved operator's home, so every consumer calls it after the owner resolve (its doc comment states
what a load made earlier reads), and reads the file through one open descriptor before it publishes a line.
An operator's file **replaces** the shipped set, its two exemptions included, rather than adding to it:

**The set in force, by the state of the operator's file**

| the file | the set in force | status |
|---|---|---|
| absent, or holds only comments | the shipped set | 0 |
| a readable regular file with a pattern | its lines alone | 0 |
| present and not a readable regular file — a directory, a dangling symlink, a FIFO, a read `access(2)` refuses | none, `MSG-S4T9` | 1 |
| holds a `!` line the parser refuses — not an absolute path, empty, an unmatched quote, text after the closing quote, a control byte | none, `MSG-R2N8` naming the line number and the line | 1 |
| holds a `!` line whose path crosses a link the sandbox account can change | none, `MSG-W2N2` naming the line, the link and the real path to write | 1 |
| holds `!` lines and no pattern | none, `MSG-J7A5` | 1 |
| read in a shell without `conf.lib.sh`'s `!` line functions | none, `MSG-X6V8` | 1 |

A refused file leaves `AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE` holding the message, and the classifier returns 3
for every path until a load succeeds, so a caller that ignores the load's status refuses as one that reads it. A file
of `!` lines alone is refused because it would replace the shipped set with an empty one; the operator's form is
a pattern beside the `!` lines, which `ai-tools-secret-patterns(5)` shows. **Every helper that changes a tree reads
the status and refuses before its first write**, and refuses the same way when the library itself does not load, since
a walk with no matcher would give the agent's group every path the operator named. `ai-tools-chown` leaves the path
sandbox-owned rather than handing a possible secret back as an ordinary file, `ai-tools-lockdown` does not lock a path
(a `--gate` caller reads exit 0 as every secret locked), `ai-tools-setgid` and `ai-tools-setfacl` do not write a group
change or an ACL entry under the project, and `ai-tools-unclaim` does not regroup a path. The launch wrapper loads
the invoking operator's file, before the drop, and refuses the launch on a refused file ([launch](launch.rule.md)).
A root helper classifies a path with the file of the operator its project resolves
to ([ownership-and-hooks](ownership-and-hooks.rule.md)), which the wrapper cannot read where that is another operator.
There, and where an edit breaks the file during a session, the session's later writes stay sandbox-owned, each handback
repeating the loader's line, until the file is fixed and `atr projects handback` runs. The claim's `[secret]` mark
([cli](cli.rule.md)) is advisory and does not mark a path on a refused file. `tests/unit/secret-patterns.sh` drives
the loader through each row and each helper's unit test drives its refusal; the boundary half is the `700` directory
`tests/boundary/access.sh` probes, which keeps the sandbox account from putting the file into any of those states.

**Replacing rather than extending has a cost the launch wrapper reports.** A file written once holds this host
to the set it listed then, and every line added upstream since is absent from it — a narrowing that goes unnoticed,
since the agent cannot read the file and a quarantine that did not happen does not write a line to any log.
`ai_tools_secret_patterns__format_drift` compares the set in force against the shipped set as a set of lines, a `!` line
by its path as written, and prints one line naming the file, what it adds, and — the half that matters — the shipped
lines it drops, up to its cap, with their count: a dropped pattern is a credential name this host no longer quarantines,
and a dropped `!` line a package tree its lockdowns seal. The launch wrapper logs that line to journald once per launch,
for every agent ([launch](launch.rule.md)): the wrapper runs as the operator before the privilege drop, so it is the one
point per session where the file is both readable and attributable to a launch, and the line is a record to act
on later, so it goes to the journal and not the terminal. A missing or empty file is the shipped set itself,
and the wrapper does not write a line for it.

**The patterns are name- or environment-anchored** (`appsettings.*.json`, `web.*.config`, `*.Production.*`, …),
**not** broad `*.*.json`/`*.*.config` catch-alls: those would also match build artifacts the toolchain must read
(`*.deps.json`, `*.runtimeconfig.json`, `project.assets.json`, `*.dll.config`), and quarantining them breaks builds.
The set uses basename-safe globs only, no bare `config`.

## Quirks

A file the agent writes whose basename matches the secret patterns, outside every `!` line, is quarantined the instant
it is written — `ai-tools-chown` chowns it to `<you>:<you> 600`, which also catches files merely *named*
after the topic, not just real secrets: a doc or rule file called `secrets.md` matches `secrets.*` and becomes
unreadable to the agent. This is why rule files use a non-matching stem (`secret-handling.rule.md`,
not `secrets.rule.md`; see [authoring](authoring.rule.md)) and docs pages are named for their verb
([docs-pages](docs-pages.rule.md)).

## Proactive: `ai-tools-lockdown` <a id="ref-section-g6s6"></a>

`ai-tools-chown` is reactive — it acts only on `SANDBOX_USER`-owned paths, so it never touches a pre-existing user-owned
secret the agent could already read. `ai-tools-lockdown` (`/usr/local/libexec/ai-tools/ai-tools-lockdown`, run
`atr projects lockdown <project>` or `sudo ai-tools-lockdown <project>`) is the proactive counterpart: it walks
the project directory its argument names, or the current directory without one, and, for every secret-named path, sets
regular files `600`, directories `700`, and owner `<you>:<you>` — revoking `SANDBOX_USER`'s read regardless
of who created the path. The owner's own private group is the target, the same one `ai-tools-chown` gives
an agent-written secret, so a secret ends up identically owned whether it was locked down proactively or quarantined
on write; leaving the group as `SANDBOX_GROUP` would re-expose it the moment the mode was widened. Each locked path also
has its sandbox residue stripped. The seal pass that follows covers the owner-only paths **under** the target and leaves
the target directory itself as it is, still pruning the subtree of an owner-only root the way the claim walkers do.
`atr projects clone` creates the clone root owner-only without a default ACL and runs its `git clone` under `umask 077`,
so a clone reaches the gate owner-only throughout, and the seal pass leaving the target alone keeps the setgid bit
and the sandbox group the clone area gave the root ([ref-section-u9a9](cli.rule.md#ref-section-u9a9)). It runs
only when that directory is an enabled project — it refuses under a disabled (`%`) line, as every walking helper does
([cli](cli.rule.md)) — and skips `!`-excluded paths, and applies each change through a pinned fd (re-verifying inode
and type) so a `SANDBOX_USER` path swap cannot redirect root's chmod/chown. `--yes` skips the TTY confirmation, and is
refused with exit 2 beside `--dry-run`, which does not ask.

`--dry-run` previews **both** passes — the secret lock and the seal — naming each path and, for a seal, what would come
off it. The seal half is the one that acts on paths the operator did not name, so a preview that showed only the secret
half would understate what an apply does. The preview runs the seal pass itself with the strip in report-only mode
(`AI_TOOLS_RESIDUE_DRY_RUN`), rather than a read-only re-implementation beside it: "what is sandbox residue" has one
answer, in `owner-only.lib.sh`, so the preview cannot come to describe a pass other than the one that follows it.
Only the mutations are skipped — every gate, guard and pinned-fd re-check still runs — and the apply confirm
is never reached, since a preview must not ask to apply.

**The preview states what its scan read.** It does not state what an apply locks or what `unlock` opens: an apply skips
a hardlinked match and a lock can fail, and `unlock` checks each path again. A secret-matching line ends
`(already locked)` where `ai_tools_owner_only__is_locked` holds over the entry's own owner and mode — an owner-only
mode, held by the operator the project resolves to, so a match the sandbox account holds at `600` does not take it —
and `(not read)` where `ai_tools_records_base__read_subject_attributes`, the reader a record's subject-type comes
from ([records](records.rule.md)), did not return them; a line after the list counts the locked matches.
Where the reading returned a file or a directory, the line's tag is that reading's type, so a mark and its tag describe
one entry. The reader's library is loaded for `--dry-run` alone, so the apply and `--gate` do not gain a way to fail,
and a dry run whose library does not load refuses before its scan (`MSG-B9F8`). The exemption block names each `!` line
of the set in force with the secret-named paths the classifier reads as exempt by it, a path counted under the exemption
the classifier publishes, the first that covers it, so a path two lines cover is counted once. Each path of the seal
pass's list that does not take a `[seal]` line takes an `[owner-only]` one, whatever left it — no residue, an owner
the pass does not act on, a pin that refused — and a line for a secret-named path ends with the exemption the classifier
published for it, whoever owns the path, followed once by a sentence naming `atr projects secrets unlock`. A target
the seal scan matched as owner-only takes a line of its own, since the scan does not read under it; the line follows
that match and not a later read of the directory, so it cannot contradict the list. These lines go to stderr
with the lists, so stdout carries the helper's `log` lines alone; they do not take a message code and are not logged,
and a path in them passes `ai_tools_log__sanitize`. The preview is text for a person, and its wording is not a contract.

A declined confirmation exits **6**, the code `ai-tools(1)` reserves for an operator's explicit decline, so a caller
tells a decline from a lockdown that ran. **`--gate`** is the claim's and the clone's secret gate in one call, which is
what keeps the gate to one `sudo` on a host whose sudo does not cache a credential: it lists each path relative
to the project, asks with a default of **yes** (the answer without a terminal, since locking moves to less access
and a declined gate stops the claim), reports the lock as one summary line with a line per path only for one
that did not lock, and writes every secret-matching path NUL-terminated to stdout, which under `--gate` does not carry
any other byte — the list `normalize_clone` prunes. The per-path record stays in the journal and `lockdown.log`. Every
way the lock can fall short exits non-zero rather than 0, since the gate grants access on 0 alone: a `find` that exits
non-zero or writes to stderr is an incomplete scan and refuses the run, each `chown` and `chmod` is checked and read
back from the pinned inode, and a secret-matching path left unlocked — hardlinked, swapped, or refused a mode — is named
and fails the run after the seal pass. `--gate` is the CLI's calling contract and is left out of the helper's usage
text; typed by hand it is parsed and refused the same way, and `--gate` with `--dry-run` is refused with exit 2
before the scan: the dry run exits 0 with the paths written and none locked, which a caller would read as a lock.
The walk does not take a skip list: a secret under `.venv` or another heavy tree is reached through the project root's
traversal, the tree's own world bits and the recursive relabel, which the claim's walks skipping that tree do not close,
and `normalize_clone` opens the tree outright. Under `.git` it prunes `objects`, `refs` and `logs` alone, the subtrees
git names itself, an object by its hash and a ref and its reflog by the branch name: no secret-named file lands there
by an operator's choice, and a ref locked owner-only would refuse git to the agent. `hooks`, `info` and the rest are
walked, since a template or a resumed clone puts an operator-written file there. The set is fixed in the helper rather
than read from `skip-dirs.lib.sh`, whose categories an operator edits in `operator.conf`, so a category override
cannot reopen it.

It is a user tool: there is **no** sudoers grant letting `SANDBOX_USER` run it, and it refuses to run as `SANDBOX_USER`.
The `ai-tools` CLI wraps it as `atr projects lockdown [path]` (it `sudo`s the helper with the project after `--`,
so sudo prompts for the projects user's password and a caller that cannot enter the tree still reaches it; `--dry-run`
and `-y`/`--yes` pass through). The argument adds a way to name the target and does not widen a predicate: root resolves
the path, the registry still decides whether it is a project and whose, and the backstop still refuses a system
directory.

### Lockdown on claim and clone

A claim runs the `--gate` form before any step that widens the agent's access, and a clone runs it between the shallow
clone and the step that opens the clone to the agent group; a declined or failed gate stops either fail-closed.
Which steps count as widening, and how a clone stays private under a guard `CLAUDE.md` until a resume passes the gate,
are [ref-section-u5h3](cli.rule.md#ref-section-u5h3) and [ref-section-u9a9](cli.rule.md#ref-section-u9a9).

**A secret-named target is checked before the scan**, and a refusal leaves every mode as it was:

| The target | Outcome |
|---|---|
| a project's own directory, in the registry of any enrolled operator, and every target of `--gate`, which is one by its calling contract | refused (`MSG-X6F8`): the lock scan would list the root among its matches and seal it, and every claim walk skips a secret-named root, so no claim grants a path under it |
| one of the `.git` subtrees the walk prunes | refused (`MSG-F3R7`): the run would find no path and exit 0 |
| a directory holding a project another operator registered | refused (`MSG-R8D5`): the lock gives the directory to the operator the run resolved, at `0700`, which blocks the other operator's access to that project |
| any other directory inside a project | locked, as a lockdown of its project locks it |

The first refusal answers every claim, every clone and a `--for` claim, since each runs the gate as root
with the owner's set, and the claim then ends as it does for any failed gate. A `!` line for the directory passes it,
and exempts every path under it, which is the operator's decision about what the agent may read there; the refusal names
that line and a rename. A target that is not secret-named is not held to the third: a lockdown of a project locks every
match under it for its own operator, those of a project another operator registered inside it among them.

## The lock and unlock of named paths: `ai-tools-secrets` <a id="ref-section-h6p4"></a>

`atr projects secrets lock` and `atr projects secrets unlock` run `ai-tools-secrets`
(`/usr/local/libexec/ai-tools/ai-tools-secrets`), through the caller's general sudo grant and without a sudoers rule,
on paths an operator names. Each changes exactly the paths named: neither walks a directory, so a directory locked takes
its subtree out of the agent's reach by its mode, and a directory opened leaves each path inside it at the mode it has.

**Every path is checked before any path changes, and one refusal refuses the run.** The helper accepts an absolute path
that `realpath -e` returns unchanged, and the CLI resolves what the operator typed and refuses a path typed
through a symbolic link under the project root, naming the real path ([cli](cli.rule.md)). Each path passes
the protected-paths backstop; has no `.git` component, read over the whole path ahead of the registry, since an entry
nested inside a `.git` directory would be its nearest project; lies in one claimed, enabled project of one operator,
the operator its owner resolution names, outside every registry `!` and `%` line; is not that project's own directory;
and is a directory, or a regular file with one link, that the operator or `SANDBOX_USER` owns. The helper refuses to run
where the sandbox account's uid or group id does not read as a number, which every owner comparison needs.
The operator's secret-patterns file must load ([Shared secret-pattern
set](#shared-secret-pattern-set-one-source-one-matcher) states what a refused file does). `unlock` grants the agent
access, so it reads the operator-configuration overlap beside the backstop and refuses on it
([ref-section-u8s7](safe-paths.rule.md#ref-section-u8s7)); `lock` takes access away and does not read it. A refusal
of the backstop or the overlap exits 3, which the CLI keeps, and every other refusal exits 1.

**`lock`** refuses a path a `!` line of the operator's set covers, naming the line, since the lock would not hold:
a file saved by rename is created shared, and no scan locks an exempt name again. A directory a `!` line covers
only inside is locked. A secret-named path and an owner-only one are locked without a question; every other path is
listed and asked about with a default of no, which `--yes` answers and `AI_TOOLS_ASSUME_YES`
does not, and without a terminal and without `--yes` the run prints the list and refuses. The lock is the lockdown's,
one implementation for both helpers (`ai_tools_owner_only__lock_fd`): a file `600`, a directory `700`, owner
`<you>:<you>`, the residue stripped, and that end state read back from the inode, so a strip that failed fails the lock.
It does not write the secret-patterns file.

**`unlock`** reports a path that is not owner-only and leaves it as it is. It refuses a path whose owner bits are empty,
and a directory whose owner bits lack search, since the grant follows them and would leave the path sealed
or the directory unentered (`MSG-B4E5`, `MSG-N3R3`). It refuses a path whose ACL the unlock would not leave
as the operator left it (`_ai_tools_secrets__find_unlock_conflict`): an entry, access or default, naming `SANDBOX_USER`
itself, which decides that account's access ahead of every group entry (acl(5)), so the group grant would not reach it
(`MSG-E5N4`); and a named entry for another account or group to which the masks the unlock writes, the owner's
permissions on the access set and `rwx` on a directory's default set, add a bit
(`ai_tools_project_permissions__find_entry_gaining_permissions`, the claim's reading), so a default entry already
in effect passes (`MSG-G5P7`). Each entry stays, as the operator's, and an ACL that does not read, or whose text
the claim's parser does not read, refuses the path under `MSG-D2F6`. The agent-only question does not stand for a grant
to another account. It refuses an owner-only secret-named path that no `!` line covers, since the next scan would lock
it again, printing the line to add (`ai_tools_conf__format_exclusion_line`) only where the sanitizer leaves it
as written: a byte it replaces prints as `?`, a glob character in a `!` line, so such a name takes the rename remedy.
Over a file whose own lines are not in force (`ai_tools_secret_patterns__is_shipped_set_in_force`) the remedy names
the shipped set to append first, since the line alone would replace that set and the loader refuse it. It also refuses
a path under a directory the agent does not enter (`_ai_tools_secrets__find_blocking_ancestor`),
which `_ai_tools_secrets__can_agent_search` decides as the kernel does (acl(5)): the owner's bits where `SANDBOX_USER`
owns it, else an entry naming that account, else the entries of the owning group and of each named group the account is
in under the mask, else the other bits. An owner-only directory the run does not name is refused naming that directory
(`MSG-M9R2`), and every other one, and one whose permissions do not read, under `MSG-A2R7`; an owner-only directory
the run names passes, since the run opens it first. It lists every other owner-only path, a secret-named one
with the line that covers it, and asks once with a default of no; no option and no environment answers the question,
and a run without a terminal refuses. An opened path takes the claim's grant on its current owner bits
through the pinned descriptor: `SANDBOX_GROUP`, setgid on a directory, the entries
`ai_tools_project_permissions__build_acl_specification` builds under `setfacl -n` with the mask
`ai_tools_project_permissions__get_owner_permissions` gives, and a directory's default entries, so a file ends `660`
and a directory `2770`. An execute bit the lock removed is not restored. On an owner-only inode the group, the setgid
bit and the default entries do not grant the agent access, so they are written first and the access entries, the write
that grants, last. Each call's status is read, and the claim's own comparison decides the result over the same
descriptor (`ai_tools_project_permissions__check_group_fd`), which also reads a named entry for `SANDBOX_USER` granting
less than the group. Directories are opened parents first, so a path named beside its owner-only directory is reached
through it.

**Each change applies to the path the check listed.** The check records each path's identity, and the change goes
through `ai_tools_safe_paths__open_pinned_path` with that identity ([safe-paths](safe-paths.rule.md)), which re-reads
the owner and the link count from the descriptor, and for `unlock` the mode, compared whole with the mode the check
read, and the ACL conflicts the unlock refuses. `unlock` also reads the directories enclosing the path again before its
first write: a named directory that did not open and a directory the agent does not enter as read then each skip
the path, since opening the directory later would expose it without a decision on it. The question leaves a window open
between the list and the apply, which these reads narrow and do not close, since a change across several inodes
is not atomic. A path that differs is skipped and named on a `not changed:` line, and the run goes on to a path it
does not depend on.

**A failed unlock is put back.** `_ai_tools_secrets__unlock_fd` writes the inode's ACL to the run's work directory
before its first write, and a change that does not take is put back through the descriptor to the group, the ACL
and the mode the pin read, then read back (`_ai_tools_secrets__restore_starting_state`), so a second run starts
from the same owner bits and opens the path on them. Where the put-back does not hold, `chmod go=` takes the group
and other bits away and leaves the owner's. Either way the path is named on a `failed:` line with the state read back
from the descriptor, under `MSG-U3E3` where the agent may still reach it, with the mode it started at, and the run exits
1 after the rest. A failed lock is named the same way, since a lock moves to less access. A decline exits 6 with no path
changed. Each change is one structured line under the tag `ai-tools-secrets` and in `secrets.log`
([logging](logging.rule.md)).

**What a lock does not stop.** A session holds write on a project's directories, so it can rename a sealed file
to another name or place, delete it, or put another file under its name; the content stays unreadable to it, since
the file's mode refuses the open. A sealed directory is not entered, and `rename(2)` refuses moving it into another
directory, which needs write on the directory moved (`tests/boundary/access.sh`); a rename beside itself stays possible.
`unlock` opens what sits at the name the operator types and does not tell a file moved there from one sealed in place:
the inode, its owner and its mode are a sealed file's. The operator is the control here: the list, with the `!` line
beside each secret-named path, and the default of no. The pages say to read a file before unlocking it, with no session
running, and that a real secret belongs outside every claimed project. A record of what root sealed where, which would
let the helper refuse a moved file and take `--yes` on `unlock`, is not built.
