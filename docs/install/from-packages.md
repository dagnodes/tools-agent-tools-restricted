# Install from packages

[Install](index.md) · **From packages** · [From source](from-source.md) ·
[Upgrade](upgrade.md) — [all docs](../index.md)

How to take a new host to a first agent session with `dnf`: the packages,
the bootstrap, an operator, a project, and the sign-in to the agent.

Run the commands as your own user, with a general `sudo` grant: `atr` calls
`sudo` for the steps that need root. The host runs Enterprise Linux 9 or 10,
or Fedora 44, with SELinux enforcing; [Install](index.md) has the full
requirements.

## 1. Add the signed repository

**Verify the key's fingerprint out of band before you import it**:
the [repository
README](https://github.com/dagnodes/pkgs/blob/main/README.md#signing-key)
states it. [Install](index.md) says why the key goes on first.

On Enterprise Linux 9 or 10:

```bash
sudo rpm --import https://pkgs.dagnodes.org/RPM-GPG-KEY-dagnodes-org
sudo dnf install https://pkgs.dagnodes.org/dagnodes-org-release-latest.noarch.rpm
```

On Fedora 44:

```bash
sudo rpm --import https://pkgs.dagnodes.org/RPM-GPG-KEY-dagnodes-org
sudo dnf install https://pkgs.dagnodes.org/fedora/dagnodes-org-release-latest.noarch.rpm
```

Run the block of your system alone. The release packages share one name,
and the Fedora build counts as the newer one, so an Enterprise Linux host
that installs that one too is left on the Fedora repository.

## 2. Install the packages

```bash
sudo dnf install 'ai-tools-*'
```

This installs every part. Each agent, integration and asset set stays
off until you enable it. To install the sandbox and one agent alone, name them:

```bash
sudo dnf install ai-tools-base ai-tools-selinux          # the sandbox
sudo dnf install ai-tools-agents-claude-code-restricted  # Claude Code
sudo dnf install ai-tools-agents-codex-restricted        # Codex
```

Name `ai-tools-selinux` yourself: `ai-tools-base` only recommends it,
and a host without it refuses every launch. The front page lists the packages
of the other parts ([ref-section-j4n5](../../README.md#ref-section-j4n5)).

The packages put the sandbox account, the `atr` command and each agent's
wrapper on the host. The agent itself is downloaded in the next step.

## 3. Enable an agent

```bash
atr admin system bootstrap
```

The bootstrap asks which installed agent this host runs, records the answer
in `/etc/ai-tools/operator.conf`, downloads Node and that agent
into the sandbox account, and enables the timer of the daily update. Answered
with none, it installs Node alone. `--agents agent-claude-code`
or `--agents agent-codex` makes the choice without asking. Read
[Scope](../about/scope.md) before you enable a second agent, since every agent
on the host shares one account ([Agents](../agents/index.md)).

Where SELinux enforces with the policy loaded and every enabled agent carries
a pin, the bootstrap also asks, with a default of yes, whether a launch
requires a pinned agent binary ([Entrypoint
verification](../system/entrypoint-verification.md)).

The skills and subagents of the asset set `core` are optional:

```bash
atr admin assets enable --set core
```

## 4. Enrol yourself as an operator

```bash
atr admin operators add "$(id -un)"
```

An operator is an account that may start a session. The enrolment names your
account in `/etc/ai-tools/operator.conf` and adds it to the `ai-ops` group.
The `ai-tools` group is the sandbox account's, and an operator is not in it
([Operators](../operators/index.md)).

## 5. Create a first project

```bash
mkdir -p ~/src
atr projects create ~/src/demo
```

A session starts only in a project you approved. The create makes the directory
with an empty git repository in it and claims it for you
([Create](../projects/create.md)). It asks whether the agent may use `.git`,
with a default of yes, and where your home directory is private, it asks this
first:

```text
Grant the sandbox account traverse-only access on them? [y/N] (default: No):
```

**Answer yes for a project in your home**: the agent has to pass
through that directory, and after a no it cannot enter the project. The grant
does not permit a listing of your home. It makes reachable what is already
world-readable there, and the prompt names the command that lists it
([Claim](../projects/claim.md)).

For a repository you already have, choose what the agent gets:

- `atr projects claim ~/src/repo` opens your real checkout, which keeps its
  history on disk. The claim reviews permissions, secrets and history with you
  before it grants access. World access it removes does not come back
  at an unclaim ([Claim](../projects/claim.md)).
- `atr projects clone ~/src/repo` makes a shallow clone in the sandbox area,
  so past commits stay out of the agent's reach and your checkout is untouched.
  It needs the group of the next step first ([Clone](../projects/clone.md)).

## 6. Give the open shell the group

The enrolment added your account to `ai-ops`, and a shell keeps the groups it
logged in with, so a launch from the shell you enrolled in is refused. Log
out and in again, or give that shell the group:

```bash
newgrp ai-ops
```

The command is needed only until your next login. `newgrp` starts a shell
whose new files take the group `ai-ops`, so create or claim the first project
before it. `atr projects clone` runs after it: the sandbox area is opened
to `ai-ops`, and a clone takes its group from that area.

## 7. Start the agent and sign in

Claude Code asks you to sign in when it starts:

```bash
cd ~/src/demo
claude
```

Codex needs its device-code login before the first turn. The login is a session
too, so run it from the project ([Codex](../agents/codex.md)):

```bash
cd ~/src/demo
codex login --device-auth
codex
```

The sandbox account has no browser, so open the address a sign-in shows in your
own. The login is stored under the sandbox account, and every operator's
session on the host uses it.

A refused launch says what it found, and names the command that corrects it
where there is one.

## 8. Check the session

Ask the agent to write a small file. After its turn, look from a shell of your
own:

```bash
ls -l ~/src/demo    # the new file belongs to you
atr status          # the version, the toolchain, the units, and each agent's pin
```

The session runs as the sandbox account, and the handback returned the file
to you. `atr status` exits 4 when something needs attention and 5
when a reading could not be made; [System](../system/index.md) says
what to read then.

[Sessions](../sessions/index.md) covers what a session loads and reaches,
[Upgrade](upgrade.md) how the host moves to a new release,
and [ref-section-a3j2](from-source.md#ref-section-a3j2) how the stack is
removed.
