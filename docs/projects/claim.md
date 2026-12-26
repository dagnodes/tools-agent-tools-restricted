# Claim a project in place

[Projects](index.md) · [Create](create.md) · **Claim** · [Clone](clone.md) ·
[Push](push.md) · [List](list.md) · [Disable](disable.md) · [Enable](enable.md)
· [Unclaim](unclaim.md) · [Remove](remove.md) · [Lockdown](lockdown.md) ·
[Lock](lock.md) · [Unlock](unlock.md) · [Handback](handback.md) ·
[Permissions](permissions.md) — [all docs](../index.md)

How `atr projects claim` registers a tree you already have, what it asks
in the order it asks, what each answer grants, and what a re-claim repairs.

```bash
cd ~/src/existing
atr projects claim .
```

The directory is required, and `.` names the one you are in; a claim
without one is refused with exit 2. Registers the tree in your project registry
and in git's `safe.directory` list, gives the agent access to it
through the shared group and the grants a claim writes, and marks the tree
as one the confined session may read. It runs only the steps that are missing,
so a re-claim over a fully claimed tree is a quiet no-op. Which files the agent
can then open, and which you keep, is on [Permissions](permissions.md);
the grants themselves are
[ref-section-h7d3](../../.claude/rules/cli.rule.md#ref-section-h7d3).

## The blocks, in the order they run

A claim is a sequence of self-contained blocks, each with its own headline, its
own list and its own decision. In the order they appear on the page:

1. **Review** — the pending steps, the notices about the tree, the drift
   reports of a re-claim, a question of its own for a directory that holds
   registered projects ([A directory that holds
   projects](#a-directory-that-holds-projects)), then the proceed confirm,
   which covers exactly the steps listed:

   ```text
   Apply these pending steps to the tree in place? [y/N] (default: No):
   ```

2. **Interior drift** — on a re-claim only, one block per kind of file
   that kept what it had where it came from. Both questions default
   to No, since each can widen what the agent reads. Each is asked under its
   own list of paths. When to say no is on [Permissions](permissions.md).
3. **Reachability** — the traverse grant on a parent directory
   whose permissions keep the sandbox account out, default No.
4. **Secret lockdown** — the scan for secret-named files, and the run's first
   `sudo` prompt. Locking what it finds defaults to Yes; declining stops
   the claim ([Lockdown](lockdown.md)).
5. **`.git` history** — whether the agent may read the repository's history,
   default Yes.
6. **Apply** — the approved steps, one result line each, then one outcome line
   per drifted file, then the closing `claimed` line.

A first claim skips the drift blocks: its normal walks repair the whole tree.
The blocks and what closes each one are
[ref-list-g6f5](../../.claude/rules/cli.rule.md#ref-list-g6f5).

## What answers a question

Every question states its default, which Enter and a run without a terminal
take; `man ai-tools` lists the questions `-y` answers.

## Reachability: a parent that keeps the agent out

```text
WARNING: parent directories block the agent
  the sandbox account must be able to traverse every parent directory to
  reach the project; the grant below is traverse-only (enter, never list
  or read)
      /home/you

Grant the sandbox account traverse-only access on them? [y/N] (default: No):
```

The session runs as the sandbox account, so a project under a directory
that account cannot enter — a private home is the usual case — is unreachable
even after a clean claim. The grant permits that account to pass through each
listed directory you own; it does not permit a listing of the directory
or the reading of a file in it, since each file's own mode still decides.
What it makes reachable is whatever under that directory is already
world-readable; where the directory is your home, the prompt names the command
that lists it, `find /home/you -maxdepth 1 -perm -o+r`, so you read the answer
for this host rather than guess it. It defaults to No because it widens access
on the project's parents.

Declining leaves every parent as it was, and the claim goes on: the closing
line says the agent may be unable to enter the project. A run
without a terminal declines, and prints the `setfacl` line for each parent
so you can apply it by hand. A parent you do not own, or a system directory,
is not offered at all: the claim says why and names `atr projects clone`
as the way in. The grant is
[ref-section-d7d5](../../.claude/rules/cli.rule.md#ref-section-d7d5).

```text
WARNING: the sandbox account cannot reach this project
  The claim can continue, but granting traversal would also widen access
  within another registered project.
  No traverse grant is offered.

    Project:             /home/you/src/app/tools
    Blocking directory:  /home/you/src/app
    Registered project:  /home/you/src/app
    Affected ACL entry:  user:alex:r-x
    Access mask:         --- -> --x
```

Nor is it offered on a parent that is, or sits inside, a project of your
registry, enabled or disabled, where the search permission it adds would also
reach another account or group: an entry the parent's ACL mask holds back,
or the parent's own group where that is neither the agent's group nor, inside
the clone area, the operators group. The claim goes on, and the block names
the entry; review that directory's ACL and claim again, or work in a clone.

The question and the grant each read every parent again. A parent whose ACL
no longer allows the grant, or cannot be verified, is left out of the question,
and at the grant it is not changed: `Traverse access was not granted.` names
the directory and the reason, without a `setfacl` line, and the claim counts
the step as not complete.

## Secret lockdown before any access

The scan runs before any step that widens the agent's access, and it is
the first `sudo` prompt of the run. Locking what it finds makes those files
yours alone; declining stops the claim, so the agent is not granted a tree
with exposed secrets in it. What the patterns match, and what they do not, is
on [Lockdown](lockdown.md).

A project whose own directory is named like a secret, such as `~/src/tokens`,
stops the claim at the scan, as a declined scan does. A `!` line for that path
in your `secret-patterns` lets it through and exempts every path under it,
so what sits there is what the agent may read
([ref-section-m2p8](lockdown.md#ref-section-m2p8)).

## `.git` history

```text
Normalize .git so the agent can access git history here? [Y/n] (default: Yes):
```

Yes opens `.git` to the agent, so it reads the repository's full history
and your own later commits stay readable to it. Decline it to keep the history
hidden; the working tree is claimed either way. A credential committed
and since removed is one `git show` away for anything that reads `.git`,
which is what this question is about ([Lockdown](lockdown.md)).

## Notices in the Review block

```text
NOTICE: configuration above this project the agent cannot read
  2 file(s) above /home/you/src/app are configuration an installed toolchain
  reads for a build here, and the sandbox account cannot open them ...
      /home/you/src/.editorconfig
      /home/you/src/Directory.Build.props
```

A build toolchain that reads configuration from the directories enclosing
a project — .NET reads `.editorconfig`, `Directory.Build.props`,
`Directory.Packages.props`, `global.json` and `NuGet.config` that way —
cannot open such a file from a session, which reaches the project and not its
parents, so the build stops with an error naming a path outside the project;
a project built with another toolchain does not raise the notice. Which files
each toolchain reads is
[ref-section-t8k3](../../.claude/rules/dotnet.rule.md#ref-section-t8k3).
The claim reports the files and changes none of them, since every step it
performs acts inside the project, and a launch reports them again. A file moved
into the project is readable to the agent; one left outside it is not.

```text
NOTICE: some paths may be skipped during the claim
  The claim avoids granting access where an ACL change would widen another
  account's permissions or where the ACL cannot be verified.
  Existing agent access may remain.

    Scan scope:                 Project tree excluding .git
    Conflicting ACL entries:    2 paths

    Affected paths:

      you:you       0640   user:alex:rw-
        /home/you/src/app/notes.txt

      you:you       0750   group:team:rwx
        /home/you/src/app/shared
```

On a path whose ACL holds an entry for another account or group that its ACL
mask holds back in part, raising the mask for the agent's grant would give
that entry the rest. The claim skips its grant on such a path, and on one
whose ACL is unverified, leaving the named ACL entries and the mask as they are
but for the permissions for others, and a directory with everything under it;
[Permissions](permissions.md) has what that means and how to let a later claim
include the path. The notice is a preview of the tree outside `.git`: each walk
reads every path again before it changes it, and counts what it skips
under `.git`. The entry for the `ai-ops` group does not conflict on a path
inside the clone area, as [Permissions](permissions.md) explains. The claim
also sets `core.filemode true` with git, which writes `.git/config` anew,
so an entry another account held on that file is not on the new one.

Two more notices name what the claim saw and left alone:

- **Setgid on an owner-only directory** held by a group
  that is neither the agent's nor your own is kept, since the claim cannot tell
  whether it was deliberate. `chmod g-s` on the directory clears it if it
  was not.
- **Drift under skip-listed directories** — `node_modules`, build output,
  caches — is reported and not repaired, since the claim's walks do not enter
  those trees. Where one of them is really source, name it in `operator.conf`
  (the notice names the key, `SKIP_ARTIFACT_DIRS_EXCLUDED_PATHS_RELATIVE`)
  and claim again; for ownership alone inside them, run
  `atr projects handback --full`.

The label step walks the tree as root, while an agent session runs as well
([ref-section-e6c6](../../.claude/rules/cli.rule.md#ref-section-e6c6)). A file
with a second name elsewhere, a hardlink, keeps the type it has, and the step
names up to 20 such files and counts the rest. On a host with no label
to apply, SELinux disabled or no `ai_tools` policy installed, the step reads
`not applicable` and the claim completes.

The claim's permission walks, which set the group, the ACL and the secret scan,
skip an owner-only path, and one an excluded line (`!`) of your project
registry covers, and report each as a count. Either mark is also how you stop
a path being reported again. The label step types the whole tree, those paths
included; what a `!` line keeps out, and what it does not take back, is
`man 5 ai-tools-project-registry`.

## A .NET tree you and the agent both build

```text
# /etc/ai-tools/operator.conf
SKIP_ARTIFACT_DIRS=[bin, obj]
```

A build can fail with `MSB3374` on a `*.Up2Date` file under `obj/`
that the other of you owns: MSBuild sets that file's time, which only its owner
may do. The handback makes the agent's files yours, so without the setting
the agent's next build meets them. With it, the handback passes over `bin`
and `obj`, and what the agent's commands create there stays the sandbox
account's; a file the agent writes there with its own file tools still comes
back to you, unless the project [switches the hooks
off](../agents/claude-code.md). A marker your own build left can fail
the agent's build either way, until you delete it or the output.

A build you run in a claimed project executes the project and MSBuild files
the agent can write, with your privileges. Who owns the output, and when, is
[ref-section-f7p3](../../.claude/rules/dotnet.rule.md#ref-section-f7p3);
`atr projects handback --full` takes it back ([Handback](handback.md)).

## Re-claiming

```bash
atr projects claim .    # from inside the project
```

Running the claim again is the repair. It reads the tree, performs
only the steps that are missing, and is a no-op when none are. Run it after you
move files in from elsewhere, after you change permissions by hand,
or when a claim stopped part-way. A re-claim repairs group, permissions
and the label; it does not hand files back, so a file the agent wrote stays
owned by the sandbox account until you run `atr projects handback`
([Handback](handback.md)).

Where a re-claim has no other step pending and a path the claim skips still
gives permissions to others, the Review block names a step of its own, behind
the proceed question, which removes those permissions alone:

```text
    - remove permissions for others (o=) from 1 path where
      the agent's access cannot be safely extended
```

Files you moved in are the usual reason to need one: `mv` keeps a file's old
group and type, so the agent cannot write that one file while everything
around it works. The re-claim lists such files, asks about each kind under its
list, and after the Apply block prints one line per file saying
whether the repair took. The questions, when to say no, and what each outcome
means are on [Permissions](permissions.md). `atr projects claim --format tsv`
writes those outcome lines to standard output as a record stream
(`man 5 ai-tools-records`), with every other line on standard error
and the questions still asked on the terminal, so a script reads the rows
alone.

## A disabled entry, and the paths a claim refuses

`projects claim` on a project you disabled does not claim over it
and does not add a second line: it reports that the project is disabled, shows
the `%` line, and offers to re-enable it behind a default-No confirm. Yes
claims the project again with its line, and its comment, where they were
([Enable](enable.md)). A disabled project that another line also covers, such
as a `%` on a directory enclosing it, is refused instead, naming that line,
and the re-enable is not offered. A disabled project whose directory is
owner-only is refused before the offer as well, and its `%` line stays.

A claim refuses, before it writes anything:

- a path an excluded line (`!`) names, since an excluded path is not a project;
- a path inside a disabled project, or under an excluded or glob line, since
  the steps that grant the agent access do not act there. The refusal shows
  the line; for a `%` line it names the `atr projects enable` that lifts it;
- a directory whose own mode has no group or other bit, such as `700`, `600`
  or `500`. The claim leaves an owner-only mode as it is and does not add
  a grant under it, and no session starts in an owner-only directory. The mode
  is yours to keep or change. On a project already listed or disabled,
  the refusal keeps its line, and `atr projects list` marks the row
  with the mode;
- a directory whose own ACL holds such an entry for another account,
  or whose ACL the claim cannot read, since the claim would leave the directory
  and everything under it and grant the agent no access there. On a project
  already listed or disabled, the refusal keeps its line;
- a path inside an operator's `~/.config/ai-tools`, that directory itself,
  or a directory holding it, such as `~/.config`, which holds the operator's
  project registry and secret patterns. The same holds
  for `atr projects create`.

## A directory that holds projects

```text
WARNING: this directory holds registered projects
  /home/you/src holds 2 project(s) registered in ~/.config/ai-tools/project-registry.
  Claiming it gives the agent every entry of the directory, ...
      /home/you/src/app
      /home/you/src/tools
Claim /home/you/src with the projects inside it? [y/N] (default: No):
```

A claim of a directory with projects registered under it gives the agent
everything in that directory, the files and directories that are not projects
among them, and each project ends up inside the new one. Where the directory
has no line of its own in your project registry, the Review block lists
the projects and asks before anything else, with a default of No. `--yes`
does not answer this question and neither does `AI_TOOLS_ASSUME_YES`: the claim
a launch offers asks it too, and a run without a terminal stops there
with the tree and the registry as they were. A directory already registered
with projects inside it is an earlier decision, and a re-claim of it names them
without asking. The list comes from the registry the run reads, yours
or, with `--for`, that operator's; projects another operator registered there
are not read.

## For another operator

```bash
atr projects claim --for svc-ci /srv/projects/api
```

The entry lands in `svc-ci`'s project registry, so files the agent writes there
come back to that account and its own agent launches there without further
setup. The tree has to be owned by that operator or by the sandbox account:
a claim for an operator over a tree they do not own would register the project
and leave the agent without access to it, so the claim refuses it up front
and names the `chown` that fixes it. The worked flow for a service account is
on [Service accounts](../operators/service-accounts.md).

The claim resolves the path as you, with or without `--for`, so a project
under a directory you cannot enter is refused, naming that directory.
Under `--for` the refusal also names a location both accounts reach
and, where the directory belongs to the target, the traverse-only `setfacl`
that lets you enter it for this command, the command again, the restore
of the directory's ACL, and the `getfacl` that shows it ([Service
accounts](../operators/service-accounts.md)). The tree itself is read
as `svc-ci`, through `sudo -u svc-ci`, so a claim over a tree only that account
can read completes; one more password prompt can precede the review on a host
whose `sudo` does not cache the password ([Service
accounts](../operators/service-accounts.md)). A refusal names `svc-ci`'s
registry as `~svc-ci/.config/ai-tools/project-registry`, and each command it
prints carries `--for svc-ci`.

## A claim that stops before completion

```text
WARNING: claim stopped before completion
  The project directory failed its ACL check.
  The remaining steps were skipped.
  The project remains registered.
  Changes already made remain in effect.
```

The claim reads the project directory's ACL before its first write and refuses
one it would skip. Where the directory's ACL changes after that, so a step's
walk skips the directory itself, the claim stops at that step: the steps
after it do not run, the registry line and the steps already applied stay,
and the agent may already have access. The block names the step and the reason.
Review the directory's ACL and claim again, or withdraw the claim
with `atr projects unclaim`, which removes the extended ACL entries
and does not restore the project's original permissions.

## A step that does not complete

```text
WARNING
  Claim completed with permission errors. Some paths may remain
  inaccessible to the agent.

  2 steps did not complete.
  Correct the reported errors, then retry the affected steps using
  the commands shown above.
```

A step that did not run, and a walk that could not write a path,
do not complete. The walk goes on past such a path and reports how many it
could not write; the log names each one and the operation that failed.
The step's line prints the command that runs the step again. Where steps
remain, the claim then asks whether to go on with them (default No). A claim
that tried every step closes with the `WARNING` block this section opens with.
One that stopped before a step closes
with `WARNING: the claim did not complete` and the `atr projects claim`
that applies the steps it did not try. A second claim does not repeat a write
that failed inside the tree, since it schedules its steps from the project
directory's state: the command the step printed does.

## Exit status

0 when the tree is claimed or there was no work; 1 when the path was refused,
the disabled project was not re-enabled, a step did not complete, or the claim
stopped at a step that skipped the project directory; 2 for a rejected command
line (a missing directory, an unknown option, a `--format` other than `tsv`); 3
when the path is a protected system directory or a home root; 4 when a drifted
file was left as it was or a scan stopped early; 5 when a file's state or part
of the tree could not be read, and when the tree could not be read as its owner
at all, in which case the claim leaves the tree and the registries as they
were. `man ai-tools` has the full list.
