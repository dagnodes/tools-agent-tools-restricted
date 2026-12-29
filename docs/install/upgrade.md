# Upgrade the stack

[Install](index.md) · [From packages](from-packages.md) · [From
source](from-source.md) · **Upgrade** — [all docs](../index.md)

Upgrading the packages with `dnf`, the one package an older host has to add
by hand, and what the daily toolchain update does to a session already running.

```bash
sudo dnf upgrade --refresh 'ai-tools*'
```

**Upgrade in place, without a `dnf remove` first**: a removal ends every
running session, an upgrade
does not ([ref-section-a3j2](from-source.md#ref-section-a3j2)). `--refresh`
forces a metadata refresh: root's DNF cache is separate from your user's
and can predate a just-published release, so a plain `dnf upgrade` may report
"Nothing to do" on a stale cache even when `dnf list` — reading a newer cache —
already shows the new version. The command moves every **installed** ai-tools
package to the new version, and a host running `dnf-automatic` does the same
unattended once its cache refreshes on schedule. To stay on the installed
version, hold the packages with `dnf`'s `versionlock` plugin
or an `excludepkgs` line in `/etc/dnf/dnf.conf`. A hold does not cover Node
and the agents' npm packages, which [update on their
own](#the-agent-toolchain-updates-on-its-own).

## What an upgrade leaves for you

```text
ai-tools: left to review after this transaction: /etc/ai-tools/operator.conf -- run: atr admin system post-upgrade
```

An upgrade keeps every configuration file you edited, so what the new version
adds to one waits for you. Once the packages are in place, `dnf` prints one
line naming each file that needs you, and `atr admin system post-upgrade` shows
what each one needs and offers the changes it can make. A line that says a file
could not be checked, or that the check did not complete, names the same
command, which prints the reason. The line comes back on each `ai-tools`
transaction until no file needs you.

## Add a package the upgrade will not

An upgrade does not add a package you do not already have, because DNF leaves
a new weak dependency off an existing install. So a host first installed
before 0.10.0 — when the SELinux policy split into its own `ai-tools-selinux`
package — keeps upgrading without the policy, and every launch on it refuses
until you add it once:

```bash
rpm -q ai-tools-selinux || sudo dnf install ai-tools-selinux
```

## A registry that does not sign after 0.32

```bash
sudo journalctl _SYSTEMD_USER_UNIT=nvm-update.service _UID="$(id -u ai-tools)" \
    --grep 'could not verify npm signatures'
```

From 0.32, the toolchain update and `atr admin system bootstrap` stop
where the npm registry signatures of the toolchain cannot be verified,
where an earlier release went on with a warning. A host where that command
finds the line before the upgrade stops updating at this release: `atr status`
reports the update skipped and names the reason. Where the registry
or the mirror the host installs from does not sign its packages, declare it
in `/etc/ai-tools/operator.conf` before the upgrade:

```text
AI_TOOLS_REQUIRE_NPM_SIGNATURES=no
```

A run that stops this way leaves each enabled agent's launcher where it was.
An invalid signature stops a run at either setting.

## A host without SELinux confinement after 0.30

```bash
atr status                                  # the SELinux status section names the refusal
```

From 0.30, a launch under `AI_TOOLS_REQUIRE_SELINUX=yes` refuses on a host
with SELinux disabled or without the `ai_tools` policy, where an earlier
release started the session with file permissions alone and a warning.
The shipped `/etc/ai-tools/operator.conf` sets `yes`, a file without the key
reads the same, and an upgrade keeps the file you have. On such a host, enable
SELinux in enforcing mode and install `ai-tools-selinux`. A container,
where SELinux reads `Disabled`, declares itself DAC-only instead,
with the commands in [SELinux confinement](../system/selinux.md); run them
before the upgrade, and its launches go on without a refusal.

An `ai-tools` command spelled as an option in an earlier release
(`--project-claim`) still runs and prints a notice naming the preferred
collection form; [option spellings](../option-spellings.md) lists each one.

Installing offline from a release archive, and what an upgrade preserves, are
in [ref-section-f5q2](../rpm-packaging.md#ref-section-f5q2).

## The project registry after 0.27

```bash
atr admin system post-upgrade
```

A registry an earlier release wrote, `~/.config/ai-tools/allowed-projects`,
still starts sessions after the upgrade, and every `atr projects` command
except `atr projects list` refuses until that command migrates it
to `~/.config/ai-tools/project-registry`. The migration keeps every entry
with its kind and its path, writes the new file in the order every later write
leaves it in, and renames the old file to a dated `.bak`; it runs unattended
too, and the upgrade's own output names it while a file remains. One kind
of line needs you: an earlier release spelled a disabled project with `!`,
the same text as an excluded path, so the migration keeps each `!` line
as an excluded path and names every one no project encloses. Change such a line
to `%` if it was a disabled project, and keep the `!` if the subtree is to stay
excluded (`man 5 ai-tools-project-registry`).

A project an earlier release claimed can carry grants written without execute
on its files. The next `atr projects claim` lists the files that carry them
under *ACL entries from an earlier claim*, and applying the pending steps,
or `-y`, walks the project and sets each file's access from your own
permissions ([Permissions](../projects/permissions.md)).

## Every installed path is restored to its owner, mode and ACL

```bash
atr admin system layout
```

The command lists every path the stack installs with the owner, mode, ACL
and SELinux type it carries now and names each that drifted. An upgrade,
a source install, the provisioning run and the entrypoint relabel each run
`atr admin system layout reconcile`, which restores a drifted entry and logs
every change under the journal tag `ai-tools-layout`. A drifted directory
or link, and a file whose mode or ACL is narrower than the one the layout
lists, are restored by the next of those runs, without a step of yours. A file
whose content is not the package's, that another account owns, or whose mode
or ACL lets another account write it, is reported and left as it is,
with the commands that restore or replace it once you have reviewed the file.
Where the report cannot show that the directories on the file's path are safe
to act through, or cannot choose a name for the saved copy, it names
what to review and does not print a command for the file. `man ai-tools-admin`
lists every state the reconcile leaves to you.

## 0.24.0: the skills move to the asset set core <a id="ref-section-y5t4"></a>

From 0.24.0 the writing standard, the reftags, engineering and governance
skills and the reference subagent ship as the asset set `core`, a package
released apart from the base packages. The command that enables a set arrives
with 0.24.0, so install the set first, upgrade, and enable it right after:

```bash
sudo dnf install ai-tools-assets-sets-core
sudo dnf upgrade --refresh 'ai-tools*'
atr admin assets enable --set core
```

On a 0.23 host the set's package only places its files, which 0.24.0 is
the first release to read. A session that starts between the upgrade
and the enable loads none of the set's skills; the upgrade's output
and `atr admin status` both name the enable until it runs.

An `operator.conf` written before 0.24.0 has no `AI_TOOLS_ASSETS` line
for the enable to take, so the enable appends one and says so. To have it land
under its header instead, run `atr admin system post-upgrade` first and adopt
the merge it offers.

What the move gives you:

- **A skill update reaches your host on its own.**
  `sudo dnf upgrade ai-tools-assets-sets-core` brings a newer text
  without a base release. A host that installed the set under its former name,
  `ai-tools-assets-core`, moves to `ai-tools-assets-sets-core`
  on `sudo dnf upgrade`; the plugin the set carries keeps the name
  `ai-tools-assets-core`.
- **You choose each asset by name.** `AI_TOOLS_ASSETS`
  in `/etc/ai-tools/operator.conf` lists what sessions load;
  `assets enable --set core` writes the whole set, and `AI_TOOLS_ASSETS=[]`
  keeps every set asset off.
- **An asset links only after its set verifies.** The set's file list is signed
  with the key the packages are; a copy that does not match it is not linked,
  and `atr admin status` says why.
- **Your own copy wins.** A root-owned entry in an agent's own directory is
  loaded in place of the set's, and a set copy of your own is read ahead
  of the packaged one; `man 5 ai-tools-assets` names the directories.

The upgrade moves the copies the base packages shipped
to `/opt/ai-tools/retired/`; the enable links the set's in their place.
What `atr admin status` reports after the upgrade, and what ends it:

| On the host | `status` after the upgrade | What ends it |
|---|---|---|
| the shipped skills, as installed | names the enable, exit 4 | `assets enable --set core`, after `dnf install ai-tools-assets-sets-core`; or `AI_TOOLS_ASSETS=[]` |
| a shipped skill edited in place | names the enable, exit 4; the edited copy is under `/opt/ai-tools/retired/` | the same; carry the edit into an agent's own directory |
| a skill of your own under a shipped name, without the managed marker | names it as foreign; kept, and loaded by codex alone | move it into an agent's own directory, or remove it |

`man ai-tools-admin` names the token the first two lines carry,
and `man 5 ai-tools-assets` the third's.

A fresh install pulls `core` as a weak dependency and does not enable it,
so an install runs the enable once ([Install](index.md)).

## The agent toolchain updates on its own

Node and each enabled agent's npm package are updated on a daily timer running
in the sandbox account's own systemd instance. That is a separate mechanism
from `dnf upgrade`, which moves this project's own packages: the timer moves
the toolchain they run the agent with. Each run verifies the npm registry
signatures of the toolchain in use, installs the current release
under `/opt/ai-tools` with every package's install scripts held back, verifies
its signatures again, and only once that verification passes runs those scripts
and repoints each agent's launcher at the new binary — so a run
that cannot verify leaves each enabled agent's launcher where it was, and none
of the unverified packages' install scripts has run.

Two consequences reach an operator:

- **A session already running stays on the version it launched
  with**, for the whole of its lifetime. The next session you start resolves
  the repointed launcher and runs the new Node.
- **A Node version a launcher or a live process still runs from is kept.**
  The prune keeps it for a later run, so no agent or running session loses
  the toolchain it runs from.

`atr status` reports when the update last ran and how it ended
([System](../system/index.md)).

## Labels under the sandbox's own trees are restored while sessions run

```text
ai-tools-selinux: NOTE /opt/ai-tools: skipped hardlinked path /opt/ai-tools/.nvm/... (link count 2, inode 1234)
ai-tools-selinux: NOTE an agent entrypoint among the paths listed takes its type from the agent relabel that follows
```

An upgrade of `ai-tools-selinux` restores the SELinux labels of the trees it
covers, the ones the agent's account writes into included: the toolchain, its
caches, each agent's config directory and the sandbox clones. Sessions
do not need to end first; the restore runs beside them
([ref-section-e6c6](../../.claude/rules/cli.rule.md#ref-section-e6c6)).

The notes name files the restore leaves as they are because each has a second
name. Where the agent's own binary is among them, the agent relabel that runs
next gives it its type, and prints its own warning if it cannot. Any other file
listed, such as a hardlinked tool under a sandbox clone's `node_modules`, keeps
the type it had. A restore that could not label an entry prints a WARNING
with the command that runs it again.

## A new entrypoint is relabelled before it is launched

A freshly installed agent binary is born with the filesystem's default SELinux
type, so starting it would not enter the session's own domain. Rather than run
the session unconfined, the launch **refuses** and says so. A root-side watcher
relabels each new entrypoint after an update, and where it has not, one command
does it:

```bash
atr admin system entrypoints relabel
```

That is the one SELinux case an operator meets in practice;
[SELinux](../system/selinux.md) covers it and the rest of the confinement
layer.
