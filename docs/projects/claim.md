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

The directory is required, and `.` names the one you are in; a claim without
one is refused with exit 2. Registers the tree in your project registry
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
   that kept what it had where it came from. Both questions default to No,
   since each can widen what the agent reads. Each is asked under its own list
   of paths. When to say no is on [Permissions](permissions.md).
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
line says the agent may be unable to enter the project. A run without
a terminal declines, and prints the `setfacl` line for each parent so you can
apply it by hand. A parent you do not own, or a system directory, is not
offered at all: the claim says why and names `atr projects clone` as the way
in. The grant is
[ref-section-d7d5](../../.claude/rules/cli.rule.md#ref-section-d7d5).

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
`Directory.Packages.props`, `global.json` and `NuGet.config` that way — cannot
open such a file from a session, which reaches the project and not its parents,
so the build stops with an error naming a path outside the project; a project
built with another toolchain does not raise the notice. Which files each
toolchain reads is
[ref-section-t8k3](../../.claude/rules/dotnet.rule.md#ref-section-t8k3).
The claim reports the files and changes none of them, since every step it
performs acts inside the project, and a launch reports them again. A file moved
into the project is readable to the agent; one left outside it is not.

```text
NOTICE: paths the claim leaves for another account's ACL entry
  2 path(s) hold an ACL entry for another account or group that the claim's
  mask would bring into effect. The claim leaves each as it is ...
        you:you            640  user:alex:rw-    /home/you/src/app/notes.txt
        you:you            750  group:team:rwx   /home/you/src/app/shared
```

On a path whose ACL holds an entry for another account or group that the path's
mode holds back in part, the agent's grant would let the rest of that entry
through. The claim leaves such a path as it is, but for its bits for other
accounts, and a directory with everything under it, so the agent does not get
access to it through the claim; [Permissions](permissions.md) has
what that means and how to let a later claim include the path. The claim also
sets `core.filemode true` with git, which writes `.git/config` anew,
so an entry another account held on that file is not on the new one.

Two more notices name what the claim saw and left alone:

- **Setgid on an owner-only directory** held by a group that is neither
  the agent's nor your own is kept, since the claim cannot tell whether it was
  deliberate. `chmod g-s` on the directory clears it if it was not.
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

## Re-claiming

```bash
atr projects claim .    # from inside the project
```

Running the claim again is the repair. It reads the tree, performs only
the steps that are missing, and is a no-op when none are. Run it after you move
files in from elsewhere, after you change permissions by hand, or when a claim
stopped part-way. A re-claim repairs group, permissions and the label; it does
not hand files back, so a file the agent wrote stays owned by the sandbox
account until you run `atr projects handback` ([Handback](handback.md)).

Files you moved in are the usual reason to need one: `mv` keeps a file's old
group and type, so the agent cannot write that one file while everything
around it works. The re-claim lists such files, asks about each kind under its
list, and after the Apply block prints one line per file saying whether
the repair took. The questions, when to say no, and what each outcome means are
on [Permissions](permissions.md). `atr projects claim --format tsv` writes
those outcome lines to standard output as a record stream
(`man 5 ai-tools-records`), with every other line on standard error
and the questions still asked on the terminal, so a script reads the rows
alone.

## A disabled entry, and the paths a claim refuses

`projects claim` on a project you disabled does not claim over it and does not
add a second line: it reports that the project is disabled, shows the `%` line,
and offers to re-enable it behind a default-No confirm. Yes claims the project
again with its line, and its comment, where they were ([Enable](enable.md)).
A disabled project that another line also covers, such as a `%` on a directory
enclosing it, is refused instead, naming that line, and the re-enable is not
offered. A disabled project whose directory is owner-only is refused
before the offer as well, and its `%` line stays.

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
the projects and asks before anything else, with a default of No. `--yes` does
not answer this question and neither does `AI_TOOLS_ASSUME_YES`: the claim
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

## Exit status

0 when the tree is claimed or there was no work; 1 when the path was refused,
the disabled project was not re-enabled, or a root step failed, the last
with the pending steps named — a re-run applies exactly those; 2 for a rejected
command line (a missing directory, an unknown option, a `--format` other than
`tsv`); 3 when the path is a protected system directory or a home root; 4
when a drifted file was left as it was or a scan stopped early; 5 when a file's
state or part of the tree could not be read, and when the tree could not be
read as its owner at all, in which case the claim leaves the tree
and the registries as they were. `man ai-tools` has the full list.
