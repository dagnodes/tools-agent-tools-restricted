# Stopping a running session

[Sessions](index.md) · **Stop** — [all docs](../index.md)

How `atr stop` ends every agent session already running on this host
and everything it spawned, what each outcome means, and what to do next.

```bash
atr stop              # terminate every agent session on this host
atr stop --dry-run    # list what would be terminated, change nothing
```

`atr stop` terminates agent sessions that are **already running**,
and everything they spawned. It is not how you finish a session you are done
with — `/exit` inside the session is, and it lets the session run its own
session-end handback. This kills the process tree instead. Every other operator
control changes what the *next* launch gets: unclaiming a project, disabling
a provider, revoking an operator, relabelling an entrypoint. This is the one
that acts on a session in flight, so it is the rung an incident actually lands
on.

The property it holds is one sentence: **a stop that is asked for and reported
as done has happened.** Everything on this page follows from that.

This page says what to run, what each outcome means, and what to do next;
`ai-tools(1)` holds the option grammar and every exit code. The invariants
the stop rests on, where containment ends, and its residual failure modes are
written for a reviewer or a contributor in [the stop
rule](../../.claude/rules/stop.rule.md).

## One form

Run it as yourself, not under `sudo` — the CLI reaches the root helper on its
own, and the bare form runs without a password at all, so an unattended
detector reaches it too
([ref-section-r5r9](../../.claude/rules/stop.rule.md#ref-section-r5r9)). Every
option falls outside that grant — `--dry-run`, `--force`, `-y` and `--all`
alike — so a flagged form prompts for your password. Root may run the command
too.

Add `-y`/`--yes` to skip the confirmation, `--force` to skip the ten-second
grace period and kill immediately. `--all` is accepted and has no effect: every
run already terminates every session. The full grammar and every exit code are
in `ai-tools(1)`.

**There is no per-project form, and a path is refused rather than ignored.**
Two reasons, and the first is the one that matters:

- *Attribution comes from the account being stopped.* A session is tied
  to a project by reading its `WorkingDirectory` from the sandbox account's own
  `systemd --user manager`. That is fine for telling you what is running; it
  is not fine for deciding what a stop reaches, because anything a session
  reports about itself would then shape what gets terminated. A unit name
  is no better — on a host without SELinux a session can reach that manager
  and choose its own. So attribution is **reported, never obeyed**, and the set
  of things terminated is decided by the one fact a session cannot influence:
  membership of the account's cgroup slice.
- *It is not a session-lifecycle command.* The routine way to end a session is
  `/exit`. This is the incident rung, and it stops every session at once.

A path is refused with exit 2 rather than accepted-and-ignored,
so that if targeted stopping is ever built — which needs a session-to-project
mapping recorded by **root** at launch, not the user manager's word —
`stop <path>` moves from *error* to *accepted*. Nobody's existing command
silently changes meaning.

## What you get

Each session is listed with its unit, how many processes it holds
and the project it is running in, and the confirmation is answered
against that list — agreeing to terminate "3 sessions" without seeing
which projects they are in is not agreeing to anything. A session whose project
cannot be read shows as `unknown` and is terminated like any other; attribution
is for you to read, so a missing one costs you a label rather than costing
the stop a target.

**Agent sessions, steps run as the account and the account's own plumbing are
counted separately.** The slice holds more than sessions. Each agent session
has a launch scope: the `sudo` the launch ran through, drawn under its session
with `\_`, marked `(launch)` and counted with its session. `PID` is the first
process of each row, and for a launch row the `ai-tools-run` whose pid names
the session's unit. `BY` is the account that started the launch, read
from the kernel, so it holds even where the session reports the wrong project.
A login session scope for every `sudo -u` or `runuser` that crossed
`pam_systemd`, and a scope for each step a root command runs as the account,
such as the npm install of `atr admin system bootstrap`, are steps run
as the account: each row names the program its first process runs, without its
arguments. The account's `systemd --user`, its `init.scope` and a dbus broker
are the account's own plumbing, marked `(account plumbing)`. A cgroup
that is not a service's, such as one a session moved a process into on a host
without SELinux confinement, is marked `(service unknown)`. Only an agent
session has a project, shown by its full path so you can tell which checkout
the stop reaches, and the sessions come in project order; every other row reads
`-` there. The handback lines printed after the stop name each project
by the same path. All of them are terminated — no cgroup is exempt — and they
are listed after the agent sessions, steps first. The headline counts the agent
sessions, and the two lines under the table say what the stop does beyond them:

```
#-- Terminate agent sessions ---------------------------------------------#
# 1 agent session(s) will be terminated, each with 10s to exit before it #
# is killed.                                                             #
#------------------------------------------------------------------------#
  SESSION                                        PID  PROCS  BY         PROJECT
  ai-tools-claude-code-4711.service             4790      1  you        /home/<you>/projects/api
   \_ session-c26.scope                         4711      4  you        (launch)
  session-c27.scope                             5120      4  you        -  (a step run as ai-tools: bash)
  init.scope                                    1802      2  -          -  (account plumbing)
  dbus-broker.service                           1850      2  -          -  (account plumbing)
  the processes in each: systemd-cgls --no-pager -u user-<uid>.slice

  A stopped session does not run its session-end handback: reclaim the projects named above afterwards.
  The stop ends every process in the ai-tools account's slice and restarts its user manager afterwards.
Stop the 1 agent session(s) and every process in the ai-tools account's slice? [Y/n] (default: Yes):
```

A stop ends a step like the toolchain update: a bootstrap step it ends fails,
and re-running `atr admin system bootstrap` completes it. A command started
by hand with `sudo -u` or `runuser` that is listed as a step is ended too,
and whether it left partial work is for whoever started it to check.
Where steps run and no agent session does, the headline leads with the steps
rather than saying that no session is running. `systemd-cgls` shows
the processes inside each row, the launch scope's `sudo` among them,
which a `ps -u ai-tools` leaves out because it runs as root.

The split is **advisory, exactly like attribution, and for the same reason**:
a unit name inside the delegated subtree is the delegatee's to choose,
so a session can name itself out of the agent class. That gains it
no exemption: every class is enumerated, listed and killed identically,
and the sweep consults neither class to decide what it reaches. What the split
buys is that the line you read first during an incident does not tell you four
agents were running when one was.

Only agent sessions produce a `projects handback` line, because only they have
a project to hand back. The account's dbus broker reports `/opt/ai-tools`
as its working directory — the control plane, which the protected-paths
backstop refuses — so listing it offered a remedy that cannot run.

## A second run is not silent

Running `stop` again straight after a successful one is **not** a no-op,
and that follows from sweeping every cgroup rather than being a defect in it.
The user manager the first run restored is itself inside the swept slice,
so the second run finds it, terminates it, and restarts it again:

```
No agent session is running. Only the ai-tools user manager and its services are active.

  SESSION                                        PID  PROCS  BY         PROJECT
  init.scope                                    1802      2  -          -  (account plumbing)
  the processes in each: systemd-cgls --no-pager -u user-<uid>.slice

  The stop ends every process in the ai-tools account's slice and restarts its user manager afterwards.
Stop all processes in the ai-tools account's slice and restart its user manager? [Y/n] (default: Yes):
```

The command is idempotent in **end state** — no sessions, manager up — which is
what "re-running is the remedy" means. It is not idempotent in what it
*reports*, and it cannot be without either exempting the manager (a cgroup
a session could then move into) or letting a name decide what is swept.

A second run also repairs the first. Where the user manager did not come back,
the account has no process left to stop, and the run starts the manager
and says so:

```
No agent session is running.
  started    user@<uid>.service  (ai-tools user manager, previously inactive)
```

No session can start until that manager runs. Where it does not start either,
the stop prints the command to run and still exits 0:

```
The ai-tools user manager did not start. New agent sessions cannot start without it. To restore it, run:
    sudo systemctl reset-failed user@<uid>.service; sudo systemctl start user@<uid>.service
```

> **The confirmation defaults to *yes*.** A bare Enter proceeds, and so does
> a run without a terminal to ask, such as a cron job or a monitor;
> only a deliberate `n` declines. This is the opposite of every other
> destructive command here, on purpose
> ([ref-section-e8k5](../../.claude/rules/stop.rule.md#ref-section-e8k5)). Use
> `--dry-run` to look without acting.

Each session then gets **up to 10 seconds** to exit on `SIGTERM` before it is
killed. The report says which pass ended it, because that is the most useful
line in the trail afterwards:

```
  stopped    ai-tools-claude-code-4711.service  (/home/<you>/projects/api)
  KILLED     ai-tools-claude-code-4823.service  (/home/<you>/projects/web)  did not exit within 10s
```

Then the slice is read again. Whatever is still live, a session launched while
the stop ran among it, is ended at once: you agreed to end every process
in the slice, so a later round neither asks nor waits. Its line names
the round, and a stop that needed one says how it ended:

```
  KILLED     ai-tools-claude-code-5120.service  (/home/<you>/projects/web)  (round 2, no grace period)

  All sessions stopped. No live cgroups remained after 2 rounds.
```

That closing line is the one to read where an earlier line says `STILL UP`.

## Outcomes

| Exit | Meaning | What to do |
|---|---|---|
| 0 | stopped and verified gone, or no session was running | reclaim the projects it names ([After a stop: reclaim](#after-a-stop-reclaim)) |
| 1 | the final check found a live cgroup or could not verify that every cgroup was empty | see [The stop did not complete](#the-stop-did-not-complete-exit-1) |
| 2 | usage — an unknown option, or a path (this command does not take a target) | run `atr stop` |
| 5 | the helper could not run (no cgroup v2, no sandbox account) | a broken host, not a failed stop |
| 6 | you declined at the confirmation | no session was stopped |
| 130 | the run was interrupted by a signal | some sessions may be partially stopped; run it again |

Exit 0 means precisely this: the command's last read of the account's slice
did not find a live process. It does **not** mean none can start afterwards —
the residual failure modes are in [the stop
rule](../../.claude/rules/stop.rule.md) — and it makes **no claim
about the user manager**: one that did not come back is reported on its own,
and is not part of this status.

## After a stop: reclaim

A stop cannot run the agent's own session-end handback — that hook fires
when an agent exits on its own terms, not when it is signalled. Files written
up to the last completed turn were already handed back; the in-flight turn's
writes may still be owned by the sandbox account. The command names the command
to run for each project it ended a session in, also where it exits 1:

```
atr projects handback /home/<you>/projects/api
```

Each line is for the operator who claimed the project: for another operator's,
add `--for <operator>` ([Take agent-written files
back](../projects/handback.md)). Otherwise it runs as printed: a path
with a space or an accented letter is quoted for the shell, so `český projekt`
reads `$'\304\215esk\303\275 projekt'`.

A session listed as `unknown` has no such line, since the stop could not read
which project it was in: run the handback for the projects you know it worked
in.

The next session of the same agent also hands back `.git`, in its own project
and in the one the session that was cut off worked in, and tells you when it
found files there.

## What a stop does not undo

Stopping ends the process. It does not roll back what the session already did:
files it wrote are on disk, commits it made are in the repository, and anything
it pushed to a remote is gone. This rung is **containment, not reversal**.
If the concern is what a session may still do rather than what it has done,
stop first and investigate second — that ordering is the point of the rung.

## The stop did not complete (exit 1)

```
MSG-F9U5
The final check found additional activity in the ai-tools account's cgroups. A session may have started or a process may have moved during the stop.
Run 'atr stop' again. To inspect the running processes first:
    sudo ps -o pid,stat,cgroup,cmd -u ai-tools
  UNEXPECTED /sys/fs/cgroup/user.slice/user-<uid>.slice/…/ai-tools-claude-code-5122.service
```

A session may have started, or a process moved to another cgroup, late
in the stop. Run it again. If sessions keep appearing, end what launches them
first.

```
MSG-W7D3
After the kill attempt, 1 of 2 cgroups still appeared active. A process may be blocked waiting for I/O, or its cgroup's state could not be verified.
Inspect the remaining processes with:
    sudo ps -o pid,stat,wchan:20,cmd -u ai-tools
  STILL UP   /sys/fs/cgroup/user.slice/user-<uid>.slice/…/ai-tools-claude-code-4711.service
```

The usual cause is a task blocked in an uninterruptible kernel call: a hung NFS
mount, a wedged block device, a stalled page fault. `ps` shows it in `D` state,
and that is how you tell this case from a cgroup the stop could not read. Worth
knowing before you escalate: a task only outlives `SIGKILL` while it is blocked
like that. It is off the run queue: it consumes no CPU, does not execute
a further instruction, and cannot start a process, but only the I/O completing
or a reboot clears it from the process table. Its kernel stack names what it
waits for:

```
sudo cat /proc/<pid>/stack
```

Where `ps` shows a process in any other state, do not read it as stopped: run
the stop again, and treat the account as still active until one exits 0.

## Reading the trail

Every run is recorded twice: to journald, and to a root-only file the sandbox
account can neither read nor append to.

```
sudo cat /var/log/ai-tools/stop.log
sudo journalctl -t ai-tools-stop _UID=0 -n 50
journalctl -t ai-tools-stop _UID=0 -o json | jq 'select(.AI_TOOLS_RESULT)'
```

Recorded: the request and who made it, which path gave consent, each session
ended and which pass ended it, and anything that survived. An interrupted run
records that too, so silence in the trail is never ambiguous.

The consent is the `AI_TOOLS_CONSENT` field of the journal record. A stop
over an empty slice does not ask, and does not write one:

| Value | The stop ran because |
|---|---|
| `flag` | the request carried its answer: `--yes`, or `AI_TOOLS_ASSUME_YES=1` in the helper's own environment |
| `no-tty` | no terminal could be asked, so the default held: a cron job, a monitor |
| `prompt` | the question was put on a terminal and not declined |
| `fallback-prompt` | the same, on an install whose message library did not load |

`no-tty` is legitimate, and is the one to look for when asking why a session
stopped at 4am.

One operator ending another operator's work is a thing the trail shows. That is
deliberate: all sessions run as one shared account, so the trail is
the only place the *human* behind a stop is recorded.

## The drill

`tests/manual/verify-live-flows.sh --stop-all-drill` runs the destructive form
end to end and checks the result against the kernel. An escalation ladder
nobody has climbed is a document, not a control — run it deliberately,
periodically, and read the trail afterwards. Without the flag the same section
still exercises everything reversible (the dry run, both refusals, the trail).
