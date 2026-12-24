---
paths:
  - "src/usr/local/libexec/ai-tools/ai-tools-stop.sh"
  - "src/usr/local/lib/ai-tools/sessions.lib.sh"
---

# Stopping running sessions (`ai-tools-stop`)

`ai-tools-stop` (`/usr/local/libexec/ai-tools/ai-tools-stop`, `750 root:root`) terminates every agent session
on the host and everything each one spawned. It is the stop rung of the incident ladder
([governance](governance.rule.md)): the one control that acts on a session **already running**, where every other
operator control — unclaiming a project, disabling a provider, revoking an operator, relabelling an entrypoint — changes
what the *next* launch gets. `atr stop`, the verb that reaches it, its option grammar, and its place among the verbs
root may run are in [cli](cli.rule.md); what an operator runs and reads is
[docs/sessions/stop.md](../../docs/sessions/stop.md); the helper's own header states its exit contract
and which externals sit on the kill path.

The property this component holds is one sentence: **a stop that is asked for and reported as done has happened.**
A session is an interactive process with tool access, running as a shared service account, able to spawn arbitrary
children, and — in the case this control exists for — one that may be doing something an operator wants ended now
and may not cooperate. The design is therefore judged by one question: can the monitored system decline, evade,
or disarm it? Every decision in this rule follows from that.

## The invariants it rests on <a id="ref-section-a4p8"></a>

| # | Invariant | Where it comes from | What would break it |
|---|---|---|---|
| I1 | A process stays in the cgroup it is in until something writes its pid to a `cgroup.procs`, and a child inherits it across `fork()`. Membership survives `setsid(2)` and the double fork that re-parents to PID 1. | `cgroups(7)` | a kernel that lets a task rewrite its own membership |
| I2 | Every process of the sandbox account lives under that account's per-user slice, `user-<uid>.slice`. | `systemd-logind(8)` places the account's user manager there, and `ai_tools_sandbox_exec__run_as_sandbox`, the route this project's root code takes to run as the account, places each run's scope there | a process escaping to another slice — needs the user manager, which SELinux denies and DAC-only leaves as a residual; a root process started as the account by another route (a plain `runuser`), which stays in its caller's cgroup |
| I3 | `SIGKILL` is neither catchable nor blockable, and `cgroup.kill` (Linux ≥ 5.14) delivers it to a whole cgroup **atomically** — one write kills every member including descendants, held by the kernel against a concurrent fork and a migration. | `signal(7)`; `cgroups(7)` | no userspace mechanism |
| I4 | The kernel answers "is anything alive here" itself: `cgroup.events`' `populated` field is 1 while the cgroup **or any descendant** holds a live process. | cgroup v2 interface files | a threaded subtree, where `cgroup.procs` reads fail — handled by reading `cgroup.threads` beside it |
| I5 | Only root may signal across accounts and write `cgroup.kill`. The sandbox account does not hold a `sudo` rule, and the session runs under `PR_SET_NO_NEW_PRIVS`, which drops `sudo`'s SUID bit outright. | the sudoers drop-in; `ai-tools-run`'s unit properties | an operator adding a rule for the sandbox account |
| I6 | The set of sessions terminated is decided by cgroup-slice membership alone — no input the account can write reaches that decision, because the command accepts neither a target nor an authorization argument, and the sweep does not exempt any cgroup in the slice. | this command's own grammar; the sweep's enumeration in `ai-tools-stop` | adding a per-project form scoped by anything the account reports |
| I7 | `/proc` and `/sys` reads plus bash builtins need no external binary. The kill path requires `sleep` alone; the log lines it writes call `logger` and `date` best-effort. | the helper's own construction | — |

Two of these carry the whole design. **I1 is why discovery is by cgroup**: a process group is broken by `setsid(2)`
and a ppid walk is broken by the double fork, so neither can enumerate what a session spawned. **I3 is why the kill is
by cgroup too**: signalling a list of pids races the fork that happens between reading the list and signalling it,
and `cgroup.kill` has no such window.

## Who may stop what <a id="ref-section-r5r9"></a>

Any `ai-ops` operator may run it, and so may root, and it terminates every agent session on the host, including other
operators'. `--all` never took an authorization input, so the command does not widen what an operator could already do,
and there is no politer form beside it, because a politer form was not a control. On a shared host one operator's stop
ends every operator's sessions, and the trail records who asked.

**It runs without a password, and that is the requirement the grant answers.** The `%ai-ops` drop-in carries a NOPASSWD
rule for the helper's bare form ([launch](launch.rule.md) holds the drop-in):

```
%ai-ops ALL=(root) NOPASSWD: /usr/local/libexec/ai-tools/ai-tools-stop ""
```

The deciding argument is automation. A service that detects a session doing something that must end now cannot answer
an interactive password prompt, so a stop gated behind one is reachable only by a human at a terminal, which makes
the ladder's last rung unavailable during exactly the incidents it exists for. The bare command is the whole
of what a detector needs, because the confirmation defaults yes and proceeds with no terminal. The trailing `""` pins
the rule to that zero-argument form, so every option — `--force` (which drops the grace period and the current turn's
unsaved work with it), `--dry-run` (a detector does not preview), `-y`, and the inert `--all` — falls outside it
and meets sudo's ordinary prompt behind a general sudo grant; `cmd_stop` passes each one through to the helper. Since
the helper does not take a target or an authorization input, the rule has no argument surface at all: the narrowest
shape a NOPASSWD rule can have.

Root reaches the same command directly: `ai-tools stop` is one of the verbs that leave operator-owned state untouched,
so the CLI allows root, and the helper requires root regardless. That matters because root is the identity a monitoring
daemon usually runs as.

What this widens, stated plainly: any `ai-ops` member ends every operator's sessions without authenticating. That is
availability-only, it was already true of anyone holding a general grant, and it moves in the **corrigible** direction:
every other control in this project resolves failure toward *less access*, and this one resolves toward *less activity*,
so making it easier to reach is asymmetrically safe.

A per-project form would have to decide which sessions belong to a project, and every available answer is written
by the account being stopped — the unit's `WorkingDirectory`, its name, its launch line. Scoping a stop by any of them
lets a session influence what a stop reaches, which is exactly inverted. The alternative that would work is
a session-to-project mapping recorded by **root** at launch (through the handback socket, whose peer uid the kernel
supplies), and that is real machinery: a verb, a registry, and its lifecycle. It is not built, because the routine way
to end a session is `/exit`, and the incident that reaches for this rung wants everything stopped. A path is refused
with exit 2 rather than accepted and ignored (`refuse_positional_argument`), so a targeted form, if built, moves
`stop <path>` from *error* to *accepted* without changing what any existing command line means.

## Where containment ends

systemd **delegates** the per-user subtree to the account — that is what lets its user manager create units at all —
and delegation permits the delegatee to move its own tasks between cgroups *inside* that subtree. Containment holds
at the delegation boundary, not within it.

On a host with the SELinux module loaded this is closed outright: the policy does not grant `ai_tools_t` any permission
on `cgroup_t` beyond a `dontaudit … getattr`, so a session can neither write a `cgroup.procs` nor create a cgroup,
and it has no `connectto` on the user runtime socket, so it cannot reach its own user manager to ask for a unit either.
**On a DAC-only host a session reaches both the delegated cgroup files and its own bus socket**, since the account owns
them.

This is why the sweep **covers every cgroup**, the account's own `systemd --user` and its `init.scope` included.
An exemption is a destination: any cgroup left out is one a session on a DAC-only host can move into, whether it is
named or identified by exact path. Covering every cgroup means there is nowhere to move to, and a unit the session asks
its manager to create is still inside the slice being swept. It also means no unit name appears in the helper at all,
so there is no name here to differ between EL9, EL10 and Fedora.

The cost is that the user manager is terminated too, and `SIGKILL` leaves `user@<uid>.service` **failed** rather
than restarting it. That is paid back rather than exempted: `restore_user_manager` runs after the kill
*and* after the verification, restarts the unit, and reports the outcome on its own, so a manager that did not come back
never changes what the command says about the stop. If it fails, the message names the fix, and the next launch needs it
before a session can start. A run that finds the slice empty starts the manager as well, so a rerun repairs a host
whose manager stayed failed; a dry run and a declined stop do not start it. A rerun is therefore not silent:
the restored manager is back inside the swept slice, so a second run terminates and restarts it again. The command is
idempotent in end state — no sessions, manager up — and not in what it reports, since a silent rerun would cost either
an exemption or a name-decided sweep.

**The slice is read again after each round, and the last read decides the exit status.** What the read after the first
round finds live is ended in a further round, up to `AI_TOOLS_STOP__ROUND_LIMIT`, without a question and without a grace
period: the consent was for every process in the slice, and the slice had its grace in the first round. A run whose last
read does not find a live cgroup exits 0, whatever a result line of an earlier round said. One that does find a cgroup
live exits 1 and names it by the run's own record: one whose last outcome is `alive` did not end under the kill, and any
other had been emptied by the run or was met by that read first (`AI_TOOLS_RESULT=reappeared`), which is what a mid-run
launch looks like from here. Re-running is the remedy for the second.

Attribution is best-effort and display-only: a `WorkingDirectory` is read from the account's own user manager,
so a rogue unit can misreport it, and all that buys is a wrong label in the table and a missing `projects handback`
line. It cannot affect what is terminated, because the sweep does not consult it. The split into agent sessions, steps
run as the account, cgroups that are not a unit's (`service unknown`) and the account's own plumbing (its user manager's
`init.scope` and dbus broker) is advisory in the same sense: the agent class comes from a unit name, which inside
a delegated subtree is the delegatee's to choose, so a session can name itself out of the agent class and does not gain
an exemption by it. A step is a scope directly under the account's slice, outside its user manager: a login session
scope (a `sudo -u`, `runuser` or `systemctl --user -M` that crossed `pam_systemd`), or a root caller's run
as the account. Its row names the program its first process runs, its `argv[0]` alone since a command line can carry
a credential, read as root from `/proc` and reduced to printable ASCII, and the words are the ones the policy unload's
refusal uses for that process, so a headline that counts zero agent sessions still names the steps it lists. A step
scope holding a pid that is the complete numeric suffix of a listed agent unit's name is that session's launch scope
instead: the launch wrapper's `sudo -u` opens it, and `ai-tools-run`, inside it, names the unit for its own pid. It is
drawn under that session's row with `\_`, as `ps --forest` draws a child, though the link is the unit's name
and not process parentage (the user manager starts the session unit), and counted with its session, and a scope
no listed unit pairs with stays a step. Each row carries the first pid its cgroup lists, or `-` for a live cgroup
whose `cgroup.procs` does not read, a launch row the `ai-tools-run` pid that named the unit, and a `BY` column: the real
uid of the parent of a scope's entry process, the one listed process whose parent is outside the scope, read as root
from `/proc` and named from `/etc/passwd`. That uid is a kernel credential, the one attribution in the table the account
cannot write; a session takes its launch scope's. The table closes with the `systemd-cgls` command that shows the same
cgroups with every process in each, a launch scope's root-owned `sudo` among them. Only an agent row carries a project,
by its full path, since a directory's name alone does not say which checkout the stop reaches; every other row reads
`-`. Agent rows are in project order, bytewise, those whose project could not be read last, each with its launch scope
under it, then the steps and the plumbing; the handback lines after a stop name each project by the same path, quoted
as one shell word, for every session the run met whose directory it could read and that is not live at the last read,
at exit 0 and at exit 1 alike. The headline counts the agent sessions, or the steps where none is listed, or says
that the account's own services alone run, or that some processes could not be matched to a service, and the two lines
under the table and the question state the rest: a stopped session does not run its session-end handback, and the stop
ends every process in the account's slice and restarts its user manager. The split orders the table, separates
the counts, and decides which rows carry a `projects handback` line; every class is enumerated, listed and killed
identically. Only an agent session gets a `projects handback` line: the account's dbus broker reports `/opt/ai-tools`
as its working directory, the control plane, which the protected-paths backstop refuses.

## Residual failure modes

Stated so the guarantee is bounded rather than overstated.

- **Uninterruptible sleep.** A `D`-state task cannot be reaped until its syscall returns; the run reports its cgroup
  as still active after the kill (exit 1), which is also how it reports one whose `cgroup.events` it could not read.
  Such a task stays off the CPU meanwhile.
- **The helper itself is `SIGKILL`ed mid-run.** An `EXIT` trap narrows the *audit* gap (it covers every signal bash can
  handle) but no mechanism narrows the *state* gap. The remedy is that the command is idempotent: run it again.
  A watchdog would be a second privileged daemon for a case a rerun already answers.
- **The launch/stop window.** A session launched after the last read is outside the command's window, and so is one met
  by it, which the run reports and does not end. Closing it needs a gate shared with the launcher, which does not exist;
  for the incident case the operator holds the launch path anyway, and for an adversarial session the answer is
  a revoked launch grant beside the stop, not a stronger promise here.
- **Blast radius.** Everything in the account's slice is in scope, including an in-flight toolchain update, a step
  a bootstrap or an uninstall runs as the account, and the account's own user manager. The updater is fail-closed
  on interruption and leaves the previous, trusted version active ([updater](updater.rule.md)), a bootstrap whose step
  was ended fails and is re-run, and the manager is restarted afterwards. Removing an agent package or the source
  install runs this command first ([updater](updater.rule.md)). Such a step is listed as a step run as the account, its
  project `-` in the table and `unknown` on its result line: the account's user manager does not know a system-manager
  scope.
- **The manager does not come back.** The restart is best-effort and reported separately. Until it succeeds no *new*
  session starts, since `ai-tools-run` launches each one as a transient unit of that manager, which is nearer
  to the point of this command than against it; the message names the command that fixes it, and the next stop makes
  the start again.
- **Kernel below 5.14 or a cgroup-v1-only host.** Without `cgroup.kill` the fallback re-collects and re-signals
  in a loop, narrowing the fork window without closing it. With no cgroup v2 hierarchy at all the helper **refuses**
  (exit 5) and names the manual command, rather than reporting that no session is running. Both supported EL targets are
  unified and ≥ 5.14.
- **Both log sinks unavailable.** The stop still succeeds or correctly fails; the record is lost. The two sinks fail
  independently.

## What the monitored system can do about it

The helper is `750 root:root` in a `750 root:root` directory, so the sandbox account cannot read, write or execute it,
and the account does not hold a `sudo` rule to reach root by, asserted from the agent's own vantage
in `tests/boundary/access.sh`. The command does not take an authorization input for it to aim at. The kill is delivered
by root to a cgroup, and no process inside the cgroup takes part in it.

**No name buys anything, because no name is spared.** One cgroup is matched by name at all — the manager unit,
`user@<uid>.service`, by exact path — and it is not an exemption: it is descended into, so its contents (`init.scope`
among them) are listed as rows of their own instead of the whole manager subtree being swallowed as one opaque row,
and each is ended on its own. Where the manager unit holds a task directly, or its task list cannot be read, it is
emitted as well, and ending it ends the whole manager subtree, so the rows after it report stopped. A nested cgroup
that names itself `init.scope`, or `user@0.service`, is enumerated like any other, because every name inside a delegated
subtree is the delegatee's to choose. Dot-named cgroups are enumerated for the same reason.

## Implementation

The functions are named for the question they answer, so the kill path reads as prose:

```
_ai_tools_stop__list_live_cgroups → find_session_cgroups → has_own_tasks → cgroup_is_live
confirm_stop → _ai_tools_stop__end_live_cgroups → end_session → terminate_gracefully → kill_outright
restore_user_manager → print_reclaim_guidance → _ai_tools_stop__report_live_cgroups
```

### The five phases

```
  ┌ 1. parse ──────────────────────────────────────────────────────────────────┐
  │  no target, no authorization input: nothing to decide, nothing to trust    │
  │  --all accepted and inert; a PATH is refused (exit 2), never ignored       │
  └────────────────────────────────────────────────────────────────────────────┘
  ┌ 2. enumerate ──────────────────────────────────────────────────────────────┐
  │  walk  /sys/fs/cgroup/user.slice/user-<uid>.slice                          │
  │        descend slices → stop at the first .service/.scope = ONE SESSION    │
  │        the manager service is descended into, emitted only with own tasks  │
  │        NOTHING is exempt -- init.scope is enumerated like anything else    │
  │  select every cgroup of the walk that reads as live, listed pid or not     │
  │  attribute each unit via WorkingDirectory  (best-effort, DISPLAY ONLY:     │
  │        it selects nothing, so `unknown` costs a label, not a target)       │
  │  classify agent session / launch / step / plumbing  (advisory, DISPLAY     │
  │        ONLY: splits the counts and orders the table; selects nothing)      │
  │  none live?  → restore the manager, exit 0 (a dry run: exit 0 alone)       │
  └────────────────────────────────────────────────────────────────────────────┘
  ┌ 3. confirm ────────────────────────────────────────────────────────────────┐
  │  the table, then a question naming the whole slice that DEFAULTS TO YES;   │
  │        consent path decided ahead of the question, and recorded            │
  └────────────────────────────────────────────────────────────────────────────┘
  ┌ 4. end each cgroup, in rounds ─────────────────────────────────────────────┐
  │  round 1, over the cgroups confirmed:                                      │
  │     SIGTERM pass, deepest-first, re-collected each second, up to 10s       │
  │        → reads empty?  outcome = terminated                                │
  │     SIGKILL pass:  write cgroup.kill (atomic, re-asserted per pass)        │
  │                 + validated per-pid kill as the pre-5.14 fallback          │
  │        → reads empty?  outcome = killed        else  outcome = alive       │
  │  read the slice again; still live → the next round, SIGKILL pass alone,    │
  │        no question, up to the bound                                        │
  └────────────────────────────────────────────────────────────────────────────┘
  ┌ 5. restore, report ────────────────────────────────────────────────────────┐
  │  the last read is the verdict: a live cgroup in it → exit 1                │
  │  restart user@<uid>.service -- AFTER that read, reported separately,       │
  │        never folded into the stop's exit status                            │
  │  name the projects handback per project of a session that ended            │
  │  exit 1: name each live cgroup, as still active after the kill or as       │
  │        reappeared (re-running is the remedy)                               │
  └────────────────────────────────────────────────────────────────────────────┘
```

### The decisions inside those phases

- **A systemd *unit* is the unit of work.** The walk descends `.slice` directories and stops at the first
  `.service`/`.scope`, emitting it whole: its nested cgroups are part of it, so descending further would list the same
  processes twice and offer a parent slice as a stoppable thing, which would take every sibling unit with it. No task is
  lost by stopping there, because the only place a task can hide from a unit walk is a slice, and a slice holding tasks
  *directly* is emitted in its own right.
- **Deepest-first signalling.** Children are reached before their parents, so a parent is never left waiting on a child
  it can still see.
- **Re-collect between passes.** A set read once and signalled twice misses whatever was forked in between. Each pass
  re-reads the cgroup.
- **Validate a pid's start time immediately before signalling it** (`/proc/<pid>/stat` field 22), so a pid recycled
  between collection and kill is skipped rather than signalled blind. This is the pre-5.14 path; `cgroup.kill`
  does not signal any pid.
- **One live reading.** The table, each round and the verdict read one set, the walk filtered by `cgroup_is_live`,
  so a cgroup the verdict finds live is one an earlier read would have listed in the same state. **An empty listing is
  checked against the slice itself**, since the walk reads one cgroup after another by its path, so it misses a process
  that moves between two of them while it reads, and one in a cgroup deeper than a path can name, which the account can
  bring about on a DAC-only host. Where the walk does not list a cgroup and the slice's own `cgroup.events` reads
  populated, the slice is the live set, and its `cgroup.kill` reaches every descendant. A pid is not what selects
  a cgroup: one whose `cgroup.procs` does not read is live without a pid to list, and takes the kill like any other.
  A pass's result is that reading too, so an empty pid list ends the graceful pass without being its answer.
- **A cgroup is read by the name the account gave it.** The name is the delegatee's to choose, and it is read bytewise:
  one trimmed of a trailing space is another path, which reads as removed and so as empty, and under a UTF-8 locale
  `read` joins a name that ends in an unfinished character to the row after it.
- **A cgroup removed while it was read is left out of the live set.** systemd removes a finished unit's cgroup at any
  moment, the read it interrupts answers live, and only an empty cgroup can be removed.
- **Every liveness read fails closed.** Only one failure means "empty": the file not existing, which is what a completed
  kill looks like, since the cgroup was removed. A permission-unreadable `cgroup.procs` reports LIVE. A threaded cgroup
  — whose `cgroup.procs` read fails while live threads sit in it — is read against `cgroup.threads` (I4), because bash
  cannot tell a failed `read(2)` from a clean EOF.
- **Verification never runs through an external command.** A liveness predicate piped through `head` answers "no tasks"
  when `head` is absent, and reports a stop as complete while the session runs. Every other external in the file fails
  toward doing *less*; that one would fail toward *claiming more*, on the one check the guarantee rests on.
- **The two attribution calls into the sandbox account's user manager run under `timeout`**, since a stop that hangs is
  a stop that did not happen, and a round makes its lookups, for the sessions it meets, ahead of its first kill. They
  are made for agent units alone, which are the rows with a project, and the first unit the manager does not answer
  for ends them for the run; a value the helper cannot interpret degrades to `unknown` ([logging](logging.rule.md)
  states the reduction it applies before printing one).

### Degradation policy: two inversions, one reason <a id="ref-section-e8k5"></a>

`sessions.lib.sh` carries a copy of this helper's cgroup mount reader, of `find_session_cgroups` and of the liveness
reads beneath it, for the policy unload's session reading ([ref-section-e6c6](cli.rule.md#ref-section-e6c6)). The helper
stays the original and does not source the library, by the first inversion in this section, and `tests/unit/sessions.sh`
holds each copy equal to it, so a fix to the walk lands in both or fails the suite.

For every other component here the safe direction is **don't act**. For this one it is **act**, so two project-wide
conventions are inverted, each for that reason alone:

1. **No required dependencies, and no `set -e`.** A missing library that aborted the run, or an unexpected non-zero
   that abandoned a half-finished kill, would be a stop that did not happen. The rule is about *abandonment*,
   and not about one shell option: `set -u` **is** used, and it ends the shell just as abruptly wherever a name
   or an argument is read unset, so a value a caller may legitimately not have passed is defaulted where it is read
   (`confirm_stop`) rather than left to abort a run mid-way. What is guaranteed is independence from *this project's*
   libraries: **no project library is load-bearing here at all.** The command does not take any input that decides
   which sessions to stop, so there is no input left for a library to gate. `log.lib.sh` and `msg.lib.sh` load
   best-effort for output quality, behind inline fallbacks that keep the sanitizer and the code-rendering the loaded
   library would supply ([logging](logging.rule.md), [messaging](messaging.rule.md)); `safe-paths.lib.sh`
   and `operator.lib.sh` are not loaded, since each exists to vet or authorize a caller-supplied target
   ([safe-paths](safe-paths.rule.md)). It is not independence from the base system: which externals a run touches,
   and which of them are on the kill path (I7), is stated in the helper's header, beside the code.
2. **The confirmation defaults to yes.** The principle in [messaging](messaging.rule.md) is unchanged — *the default is
   the safe outcome* — and which outcome is safe is what flips: for the one control whose job is to end a session
   already running, declining is the failure. A bare Enter, a run without a terminal and an absent `msg.lib.sh` all
   proceed; only a deliberate `n` declines, and `--dry-run` is how the command is looked at without acting.
   The no-terminal path is a legitimate path here, so the helper records **which** path gave consent beside the answer,
   and decides it ahead of the question, the same with `msg.lib.sh` and without it: `--yes` and `AI_TOOLS_ASSUME_YES=1`
   record `flag`, and a terminal that does not open records `no-tty`, neither asking the library. The question is put
   on a terminal alone, through the library (`prompt`) or the helper's own read (`fallback-prompt`), and either value
   states that it was not declined there; whether a typed answer or Enter carried a `prompt` is on the library's audit
   line.

## Design notes

Each of these looks like a defect to a fresh reader, and each is deliberate: a change reverting one of them retires
the guarantee its row names.

| Decision | Why |
|---|---|
| The confirmation defaults **yes** | for the one control whose job is to act, declining is the failure ([Degradation policy](#degradation-policy-two-inversions-one-reason)) |
| No `set -e`, no required library, and every value defaulted where `set -u` would abort | an aborted run is a stop that did not happen, including one aborted by an argument a caller did not pass ([Degradation policy](#degradation-policy-two-inversions-one-reason)) |
| There is **no per-project form**, and a path is an error | every way to attribute a session to a project is written by the account being stopped ([Who may stop what](#who-may-stop-what)) |
| A path errors rather than being ignored | it keeps targeted stopping addable later without changing what an existing command means ([Who may stop what](#who-may-stop-what)) |
| **No cgroup is exempt**, `init.scope` included | an exemption is a cgroup a session can move into on a DAC-only host ([Where containment ends](#where-containment-ends)) |
| The user manager is restarted, not spared | the exemption it would need costs more than the restart does ([Where containment ends](#where-containment-ends)) |
| The restart runs after verification and is reported on its own, outside the exit status | the invariant is that the *stop* happened; the manager is a separate fact ([Where containment ends](#where-containment-ends)) |
| Liveness comes from cgroups only | systemd never decides whether something is running ([The decisions inside those phases](#the-decisions-inside-those-phases)) |
| Attribution is best-effort and display-only | the sweep does not consult it, so a misreported project costs a label rather than a target ([Where containment ends](#where-containment-ends)) |
| Agent sessions with their launch scopes, steps run as the account and account plumbing are counted apart, advisorily | the agent class comes from a unit name, so it is the account's word; it labels a row and never selects one, a headline that counted four units of scaffolding as four agent sessions misread the incident, one that called a login session scope plumbing hid a process someone started, and one that counted each session's launch scope as a step doubled the work it reported ([Where containment ends](#where-containment-ends)) |
| A later round does not ask and does not give a grace period | the consent and the grace were the slice's, given in the first round; a second grace is time for work started during the stop ([Where containment ends](#where-containment-ends)) |
| The rounds have a bound, and what the last read finds is reported | on a DAC-only host the account can start work as fast as a round ends it, so a loop to the end is one the monitored system can hold open ([Where containment ends](#where-containment-ends)) |
| A second run terminates and restarts the manager again | idempotence is in end state; a silent rerun costs either an exemption or a name-decided sweep ([Where containment ends](#where-containment-ends)) |

## Quirks

- **A cgroupfs file stats as zero bytes**, as procfs and sysfs files do, so `[[ -s <cgroup>/cgroup.procs ]]` is false
  however many tasks the cgroup holds. Whether a cgroup holds a task is answered by reading the file, as `has_own_tasks`
  does.

## Why not

- **`systemctl --user -M ai-tools@.host stop <unit>`.** The obvious one-liner is the wrong instrument for four reasons,
  each of which is a chunk of the code. It asks the monitored system's own manager, which runs as the account being
  stopped over a bus that account can reach, so its answer is the session's account of itself. It reports on unit state
  rather than on processes: "the unit is gone" and "no task is left" are different facts, and a wedged manager,
  an absent machine transport and "already stopped" are one exit status, so the helper never lets systemd decide
  liveness and verifies against `cgroup.procs` and `/proc`, where the kernel wins when the two views disagree. It is
  unavailable exactly when it is needed, since an incident is when the user manager is most likely to be wedged,
  which is why the kill path depends on no project library, no `set -e`, and no external binary but `sleep`, its log
  lines calling `logger` and `date` best-effort (I7). And it stops one named unit, where the command has to *find*
  the sessions first, across a delegated subtree whose names the delegatee chooses, and say what it did. Almost none
  of the code is the turning off: it is discovery, consent, verification, restoration, and the record.
- **A dedicated slice for agent sessions.** Launching into an `ai-tools.slice` would let the sweep spare the user
  manager structurally instead of restarting it. It would also put every cgroup *outside* that slice out of reach,
  and on a DAC-only host a session can create a unit there by asking its own user manager, so the slice would buy
  a tidier blast radius at the cost of the property that makes this rung worth having. Revisit only together
  with closing that reach.

## Deferred

Known, bounded, and not built:

- **Pin the cgroup by file descriptor.** A unit can exit and systemd recreate the same path, so a kill could
  in principle hit a newer invocation. Holding an fd on the cgroup directory and working through `/proc/self/fd/<n>/`
  makes a recreated path read `ENOENT`. The worst case today is stopping a *newly started session of the same account*,
  which is not an escalation and is what `--all` would do anyway.
- **A root-recorded session registry.** The prerequisite for any per-project form: `ai-tools-run` recording unit→project
  through the handback socket, whose peer uid the kernel supplies, so the mapping is not the account's word. A verb,
  a registry, and its lifecycle, deferred because `/exit` covers the routine case ([Who may stop
  what](#who-may-stop-what)).
- **A launch/stop gate.** A session launched after the last read is outside the window; closing that needs the launcher
  to take the same lock. It would also serialize concurrent stops, whose current cost is duplicate audit events rather
  than a wrong result.
