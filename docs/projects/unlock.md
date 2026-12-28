# Unlock a file or directory

[Projects](index.md) · [Create](create.md) · [Claim](claim.md) ·
[Clone](clone.md) · [Push](push.md) · [List](list.md) · [Disable](disable.md) ·
[Enable](enable.md) · [Unclaim](unclaim.md) · [Remove](remove.md) ·
[Lockdown](lockdown.md) · [Lock](lock.md) · **Unlock** ·
[Handback](handback.md) · [Permissions](permissions.md) — [all
docs](../index.md)

How `atr projects secrets unlock` opens a locked file or directory to the agent
again, after you have read it, with the access a claim gives every other path.

```bash
cat ~/src/api/appsettings.Development.json   # read what the agent would read
atr projects secrets unlock ~/src/api/appsettings.Development.json
```

The command lists each path it would open and asks once, with a default of No.
An opened path is in the `ai-tools` group with the claim's ACL entries, each
granting what the path's owner can do: a file ends `660`, a directory `2770`.
An execute bit the lock removed stays off. The command takes one or more files
or directories of one claimed project, runs through `sudo`, and refuses
the whole run, with no path changed, when it refuses one path. `--for` acts
on a project in another enrolled operator's registry.

## What it opens and what it refuses <a id="ref-section-g3q3"></a>

| The path you name | What `unlock` does |
|---|---|
| it is not locked | reported, and left as it is |
| locked, its name matches a secret pattern, a `!` line covers it | listed with the line |
| locked, its name matches a secret pattern, no `!` line covers it | refused, printing the line to add |
| locked, any other name | listed |
| locked, its owner has no permission on it | refused: the agent would get none |
| a locked directory its owner does not search | refused: the agent would not enter it |
| locked, an ACL entry names the agent's own account | refused: that entry, not the group, decides its access |
| locked, an ACL entry for another account its mode masks now, which the unlock's mask would widen | refused: the unlock would give that entry additional permissions |
| inside a locked directory you do not name | refused, naming the directory |
| inside a directory whose permissions keep the agent out | refused, naming the directory |

`atr projects lockdown --dry-run` lists the paths sealed under a project
and ends the line of each one a `!` line covers with `(exempt by !`
and the line: those are the secret-named paths this command opens
where the table lets it ([Lockdown](lockdown.md)).

```bash
printf '\n%s\n' '!/home/op/src/api/appsettings.Development.json' >> ~/.config/ai-tools/secret-patterns
atr projects secrets unlock ~/src/api/appsettings.Development.json
```

A secret-named file opens only where a `!` line of your `secret-patterns`
covers it: without the line, the next lockdown or claim locks it again.
The refusal prints the line; add it on a line of its own, as the `printf` does,
since a last line without its line feed would take the `!` line into itself,
then run the unlock again. Where your file holds only comments, a `!` line
alone would replace the shipped patterns and the file would be refused,
so the refusal says to copy the shipped set in first:

```bash
{ printf '\n'; cat /usr/share/ai-tools/secret-patterns; } >> ~/.config/ai-tools/secret-patterns
printf '\n%s\n' '!/home/op/src/api/appsettings.Development.json' >> ~/.config/ai-tools/secret-patterns
```

A name that does not print as typed, one with a character outside plain ASCII,
does not get a line to copy; rename the file first.

A path inside a locked directory opens when you name the directory in the same
run, and the command opens directories before the paths inside them; a path
whose directory did not open is left locked. A directory it opens leaves each
path inside it at the mode it has.

```bash
atr projects secrets unlock -- "$@"
atr projects secrets unlock ./--notes
```

Every argument after `--` is a path, so a script passes names it does not know
after it, and `./--notes` names a file whose name starts with `-`. A name
after `--` that does not exist and looks like an option is refused with a note
that options go ahead of `--`.

The command refuses a symbolic link, a hardlinked file, a file another account
owns, the project's own directory and a path under `.git`, and a path you type
through a symbolic link inside the project, naming the real path to type. It
opens a path only while that path is still the one it listed, at the mode it
listed, and while the directories enclosing it still let the agent in. A path
whose change does not take is put back as it was, named on a `failed:` line,
and the command goes on to the next path; run the unlock again once the cause
is cleared. Where the put-back does not hold, its group and other bits come
off and the line names the mode it started at.

## The question, and the check that is yours

No option answers the question, and a run without a terminal prints the list
and refuses. **Read each file before you answer, with no session running
in the project.** A session can rename a locked file, and put another file
under its name, without reading either; the command opens what sits at the name
you type and cannot tell a file moved there from the one you locked
([ref-section-c6j8](lockdown.md#ref-section-c6j8)).

## Exit status

0 when every listed path is open, or none was locked; 1 when a path or your
`secret-patterns` is refused, a path changed between the list and the unlock,
or a change did not take, each named; 2 for a rejected command line, `--yes`
among them; 3 when a path is a protected system directory or overlaps
an operator's ai-tools configuration; 6 when you declined, with no path
changed. `man ai-tools` has the full list.
