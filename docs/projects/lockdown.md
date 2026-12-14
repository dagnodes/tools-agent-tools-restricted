# Lock secrets away

[Projects](index.md) · [Create](create.md) · [Claim](claim.md) ·
[Clone](clone.md) · [Push](push.md) · [List](list.md) · [Disable](disable.md) ·
[Enable](enable.md) · [Unclaim](unclaim.md) · [Remove](remove.md) ·
**Lockdown** · [Handback](handback.md) · [Permissions](permissions.md) — [all
docs](../index.md)

How a secret-named file is kept out of the agent's reach, when the scan
that finds one runs on its own, and what the pattern set can and cannot
recognize.

```bash
atr projects lockdown ~/src/api   # scan for secret-named files and lock what it finds
```

Lists every file under the project whose name matches a secret pattern, outside
the paths you exempt, and once you confirm makes each one yours alone,
which takes the agent's read away. It runs through `sudo`; its question
defaults to No, and `-y` answers it. Run it after adding a credential file
to a claimed tree, or before re-running a claim that stopped. Without
a directory it acts on the project the current directory is in, named on its
first line.

## A secret-named file is locked, not shared

A file whose name matches a known secret pattern — `.env`, `*.key`, `*.pem`,
the most common SSH private key names (`id_rsa`, `id_ed25519` and the other
`id_` names the shipped set lists), `kubeconfig`, and the rest of the shipped
set — is treated apart from every other file in a claimed tree. Where the agent
writes one, the handback locks it to you alone rather than returning it
to the shared ownership every other file gets ([Permissions](permissions.md)),
and the session and the operation log each record that it did.

The same scan runs **before** a claim or a clone grants anything, as the first
`sudo` prompt of the run, and declining it stops the command, so access is
never granted over exposed secrets. The gate is
[ref-section-u5h3](../../.claude/rules/cli.rule.md#ref-section-u5h3).

## What the walk covers

The walk enters the heavy trees a claim's own walks skip — `.venv`, caches —
since a secret under one of them is otherwise reachable through the tree's own
permissions. The shipped set exempts every `node_modules` directory
and a venv's `site-packages`, so the walk leaves a file there unlocked whatever
its name, a credential you keep there among them; [Your own
list](#your-own-list) seals one. Under `.git` it skips `objects`, `refs`
and `logs`, the subtrees git names itself and where no file lands
by an operator's choice, and walks the rest, where a hook template or a resumed
clone puts an operator-written file such as `hooks/deploy.pem`. The walk is
[ref-section-g6s6](../../.claude/rules/secret-handling.rule.md#ref-section-g6s6).

```bash
atr projects lockdown --dry-run ~/src/api
```

`--dry-run` names every path the lockdown would lock, and what it would strip
from the paths you have already sealed by mode, and does not change a file.
`-y` skips the confirmation; beside `--dry-run` it is refused with exit 2,
since a dry run neither changes a path nor asks.

## Sealing a path by mode

```bash
chmod -R go-rwx path/to/dir
atr projects lockdown path/to/project   # apply the seal's cleanup now
```

A path with no group and no other bits — a file or directory only you can open
— is your standing "keep this private" signal, and every command here honours
it: a claim does not open it, a sealed directory takes its whole subtree
with it, and the claim reports how many paths it left alone. The seal holds
even if you widen the mode again later, because each pass over the tree also
strips what the path inherited from the claimed tree around it;
`projects lockdown` runs that pass at once instead of at the next claim
or session start. Check the result with `getfacl -e path`, which shows
effective access. What the seal is, and what a pass strips, is
[ref-definition-e3h3](../../.claude/rules/secret-handling.rule.md#ref-definition-e3h3).

Two things to know:

- A setgid bit set to some third group is taken as deliberate and kept.
  The claim reports it rather than clearing it; clear it with `chmod g-s` if it
  was not intended.
- To keep the claim's permission walks and the hand-back out of a subtree
  whatever its mode, add an excluded line, `!` and the path,
  to `~/.config/ai-tools/project-registry`; the label step still types it,
  and `man 5 ai-tools-project-registry` states what the line does not take
  back.

## What the patterns do not cover

Matching is on **names**, not contents, and the shipped list is a baseline
of the credential names software writes in general. A secret under a name
the list does not know is yours to handle first: make it owner-only,
which a claim then leaves alone, or exclude it with a `!` line in your project
registry, which the hand-back and the claim's permission walks skip whatever
its mode.

## Your own list

These commands start from a file holding only comments, as enrolment writes it:

```bash
cat /usr/share/ai-tools/secret-patterns >> ~/.config/ai-tools/secret-patterns
echo '!/home/op/src/api/.env.example' >> ~/.config/ai-tools/secret-patterns
```

Your own list lives at `~/.config/ai-tools/secret-patterns` and **replaces**
the shipped set, so only what it lists is sealed. The first command appends
the shipped set, which the package installs
as `/usr/share/ai-tools/secret-patterns`, and the second adds an exemption
beside it. A file of `!` lines alone is refused; one that keeps exemptions
alone writes one pattern no file carries beside them, such
as `id_rsa_always_locked*.example`, and seals none of the shipped names. Leave
out a shipped `!` line to seal what your patterns name under it; a name
the shipped set lacks, such as a key saved under another `id_` name, takes
a line too. `man 5 ai-tools-secret-patterns` states the command that prints
the shipped entries your file does not hold, the journal line that names
what your file drops, and the files it refuses.

## A matched file the agent must read

```text
!/home/op/src/api/appsettings.Development.json
!/home/op/src/api/*/appsettings.Development.json
```

A pattern also matches some files a build or a run reads. A web project's
`appsettings.Development.json` is one: `dotnet build` copies it into `bin/`,
and the app reads it when it starts in Development, so with the file locked
both fail inside a session with `Access to the path … is denied`. The first
line this section opens with exempts the file, and the second each copy a build
writes under the project, since the `*` of a `!` line spans directories: it
covers every file of that name under the project, one created later included;
a claim, a clone, `projects lockdown` and the handback then leave each shared.
A `!` line on a directory exempts everything under it.

Exempt a file only after reading it. What the agent reads can reach the model
provider with its requests, so the file should hold only settings you are
content to send there; an exemption opens it whatever it holds. Each of these
holds shared settings by its framework's convention, and each fails a build
or a run while it is locked:

| File | Its framework's convention | Locked |
|---|---|---|
| .NET `appsettings.Development.json` | development settings; secrets go to `dotnet user-secrets` | `dotnet build` fails with `MSB3021` |
| Angular `environment.development.ts`, `environment.prod.ts` (`environment.ts` does not match a shipped pattern) | compiled into the browser bundle | `ng build --configuration development` fails with `TS6053` |
| a project `.npmrc` without a token | registry settings; the token goes in your `~/.npmrc` | npm skips the file and its settings without a message |
| `.env.example` | the template a project ships, with placeholder values | a read inside a session is refused |

A real secret stays out of those files. For .NET, `dotnet user-secrets` keeps
it under `~/.microsoft/usersecrets/` in the home of the account that runs
the app; a session runs as the `ai-tools` account, so its build does not read
yours. For npm, the token goes in your own `~/.npmrc`. A session that runs
or debugs such a project gets throwaway development values: whatever its
environment or the `ai-tools` home holds is readable by the agent, the same
exposure as an exempted file.

A file a lockdown already sealed stays sealed after you add its line. Unlock it
by hand once:

```bash
cat ~/src/api/appsettings.Development.json   # read what the agent would read
sudo chgrp ai-tools ~/src/api/appsettings.Development.json
chmod 660 ~/src/api/appsettings.Development.json
```

The `chgrp` runs under `sudo` because your account is not a member
of the `ai-tools` group. With the `!` line in place, the next claim, clone
or `projects lockdown` leaves the file as it is; without one, it locks the file
again.

## A project directory named like a secret <a id="ref-section-m2p8"></a>

A project whose own directory matches a pattern, such as `~/src/tokens`, is
refused by `projects lockdown` before its scan, with no file changed. A claim
then stops as it does when you decline the scan, and a clone stays on disk
private and unregistered, as [ref-section-u2t8](clone.md#ref-section-u2t8)
states for a scan that did not run. Write a `!` line for the directory in your
`secret-patterns`, which exempts every path under it, so what sits there is
what the agent may read; or rename the directory.

## Git history is a separate exposure

A credential committed years ago and since removed is invisible in the working
tree and one `git show` away for anything that can read `.git`, which is
what a claim's `.git` question ([Claim](claim.md)) and the shallow clone
([Clone](clone.md)) answer.

## Exit status

0 when the files are locked or none matched; 1 when your `secret-patterns` is
refused or the project directory is named like a secret, with no file changed;
2 for a rejected command line (`-y` with `--dry-run`); 3 when the path is
a protected system directory or a home root; 6 when you declined, with no file
changed. `man ai-tools` has the full list.
