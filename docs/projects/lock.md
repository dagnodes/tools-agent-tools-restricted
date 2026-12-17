# Lock a file or directory

[Projects](index.md) · [Create](create.md) · [Claim](claim.md) ·
[Clone](clone.md) · [Push](push.md) · [List](list.md) · [Disable](disable.md) ·
[Enable](enable.md) · [Unclaim](unclaim.md) · [Remove](remove.md) ·
[Lockdown](lockdown.md) · **Lock** · [Unlock](unlock.md) ·
[Handback](handback.md) · [Permissions](permissions.md) — [all
docs](../index.md)

How to make one file or directory of a claimed project yours alone,
so the agent cannot read it, whether or not its name matches a secret pattern.

```bash
atr projects secrets lock ~/src/api/.env.local ~/src/api/keys
```

Each path you name ends yours alone: a file `600`, a directory `700`, in your
own group, and the agent's group and ACL entries come off it. The command takes
one or more files or directories of one claimed project, runs through `sudo`,
and lists the paths before it changes one. Every path is checked first, and one
it refuses refuses the run, with no path changed. `--for` acts on a project
in another enrolled operator's registry.

## What happens to each path

| The path you name | What `lock` does |
|---|---|
| a `!` line of your `secret-patterns` covers it | refused, naming the line |
| its name matches a secret pattern | locked without a question |
| it is already yours alone | locked again without a question |
| any other file or directory | listed, then one question, default No |

```bash
atr projects secrets lock --yes ~/src/api/notes/plan.txt
```

`--yes` answers the question, for a run without a person at the terminal.
Without a terminal and without `--yes` the command prints the list and refuses.
Declining exits 6, and the command does not change a path, the ones it would
lock without asking included.

A `!` line refuses the lock because the lock would not hold: a file saved
by rename is created shared, and no lockdown locks a path the line exempts.
Remove or narrow the line first. A directory is locked where a `!` line covers
only a path inside it.

A locked directory takes its subtree out of the agent's reach. The command does
not walk into it, so each path inside keeps the mode it has.

```bash
atr projects secrets lock --yes -- "$@"
atr projects secrets lock ./--yes
```

Every argument after `--` is a path, `--yes` among them, so a script passes
names it does not know after it, and `./--yes` names a file of that name.
A name after `--` that does not exist and looks like an option is refused
with a note that options go ahead of `--`.

The command refuses a symbolic link, a hardlinked file, a file another account
owns, the project's own directory and a path under `.git`, and a path you type
through a symbolic link inside the project, naming the real path to type. It
changes a path only while that path is still the one it listed, and a lock
that does not take is named on a `failed:` line with the mode it was left at.

## Lock a file again after an edit

```bash
atr projects secrets lock ~/src/api/.env.local
```

An editor that saves by writing a new file and renaming it over the old one
replaces a locked file with a new one, which the claimed tree makes shared
again. Run the lock again after such a save. The next `atr projects lockdown`
or claim also locks a secret-named file; a file no pattern names is locked
by this command alone.

## A directory of your own for a real secret

```bash
mkdir ~/src/api/private
atr projects secrets lock ~/src/api/private
```

A real secret belongs outside every claimed project. Where one has to sit
inside a project, keep it in a directory you lock: its mode, yours alone, keeps
the agent from listing it, reading what is in it, adding a file to it,
and moving it into another directory. A lock keeps a file's content
from the agent and not its name;
[ref-section-c6j8](lockdown.md#ref-section-c6j8) states what a session can
still do around a locked path.

A claim leaves a locked directory as it is. A `!` line for it in your project
registry keeps every walk out of it whatever its mode later; add the line
after the lock, which refuses a path the registry excludes.

## Exit status

0 when every path is locked; 1 when a path or your `secret-patterns` is
refused, a path changed between the list and the lock, or a lock did not take,
each named; 2 for a rejected command line; 3 when a path is a protected system
directory; 6 when you declined, with no path changed. `man ai-tools` has
the full list.
