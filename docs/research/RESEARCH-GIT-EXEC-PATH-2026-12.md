# Research: Git exec-path frontend for the confined identity (2026-12-02)

Status: research complete, design chosen, implementation not started.
Supersedes the open item in `SPEC-GIT-WSGIT` 13.6 (S16) and corrects 7 and 15.2.
Companion to `RESEARCH-GIT-EXEC-IDENTITY-2026-11.md` (F1 to F15).

## 1. Problem

Real Git runs as the confined `wsgit` identity with an empty capability
bounding set. Git dispatches its own subcommands (`rev-list`, `pack-objects`,
`index-pack`, `maintenance`, and every other `git-*` helper) through its exec
path. Every one of those execs fails, so `git fetch` and `git push` cannot
complete from an agent account.

The hook path was solved with a capless broker client. The subcommand path was
never solved. This document establishes why, and chooses the design.

## 2. Method

1. Read the delivery code: `scripts/lib/guard-host-exec.sh`,
   `scripts/lib/guard-install-modes.sh`, `scripts/install-git-guard`.
2. Read the confinement code: `git-guard/src/exec.rs`, `exec_env.rs`,
   `child_env.rs`, `linux_ffi.rs`, `main.rs`, `wsgit.rs`.
3. Read the existing capless channel: `src/hook_client/main.rs`,
   `git-guard/src/hookbroker/mod.rs`.
4. Measure the live host: `getcap`, `getfacl`, `lsattr`, `stat`, and the errno
   returned by a real agent `git fetch` before and after an ACL change.
5. Read upstream Git source for how subcommand descriptors are wired.
6. Read `capabilities(7)` for the exact kernel rule.

No claim below rests on assumption where a measurement or a source was
available. Anything not proven is marked as such.

## 3. Platform facts observed

### 3.1 The guard binary carries file capabilities with the effective bit

```
$ getcap /usr/bin/git
/usr/bin/git cap_chown,cap_dac_override,cap_fowner,cap_setgid,cap_setuid,cap_setpcap=ep
```

`=ep` means the file effective bit is set. By `capabilities(7)` that makes the
guard a **capability-dumb binary** for the kernel's safety check.

**Correction 2026-12-09.** The six-capability set above is the state at the
time of this research. `cap_sys_admin` was added afterwards, solely to
`unshare(CLONE_NEWNS)` for the confined child's private mount view of
`/bin/sh` (SPEC-GIT-WSGIT 7.6). The live workload set is now seven:
`cap_chown,cap_dac_override,cap_fowner,cap_setgid,cap_setuid,cap_setpcap,cap_sys_admin=ep`.
It is never loaned to the child, whose bounding set is emptied immediately
after the unshare.

### 3.2 The guard is sealed and execute-restricted

```
$ lsattr /usr/bin/git            # as root
----i---------e------- /usr/bin/git
$ stat -c '%a %U:%G' /usr/bin/git
710 root:root
```

ACL before the change: `user::rwx`, named `--x` entries for `agent`, `admin`
and the `hp-*` fleet accounts, `group::--x`, `mask::--x`, `other::---`.
**No `wsgit` entry.**

### 3.3 The exec path points at the guard

`scripts/lib/guard-host-exec.sh:296` installs
`/usr/lib/git-core/git -> /usr/bin/git` after dpkg-diverting the real package
binary to a root-only `0700` slot. Every `git-*` helper in that directory is a
symlink to `git`, so every subcommand resolves to the guard.

### 3.4 `GIT_EXEC_PATH` never reaches real Git

`git-guard/src/child_env.rs:15` lists `GIT_EXEC_PATH` in
`CHILD_EXEC_CHANNELS`, dropped for every caller including root. Real Git
therefore always uses its compiled-in exec path. There is no environment route
to a different frontend.

### 3.5 The confined child empties its bounding set

`git-guard/src/linux_ffi.rs:85` `drop_bounding_set()` issues
`PR_CAPBSET_DROP` for every capability. `exec.rs` calls it before the uid
switch. `exec_env.rs:110-115` already documents the consequence for the guarded
shell.

### 3.6 The errno changed when the ACL was fixed

A root operator applied exactly one change: `setfacl -m u:wsgit:--x
/usr/bin/git` (unseal, grant, reseal; mode and owner asserted unchanged).

| State | agent `git fetch` result |
|-------|--------------------------|
| no `wsgit` ACL entry | `fatal: cannot exec 'rev-list': Permission denied` (EACCES) |
| `wsgit:--x` granted | `fatal: cannot exec 'rev-list': Operation not permitted` (EPERM) |

Same for `pack-objects` during push and `maintenance` during commit. The ACL
was a real defect and is now fixed, but it was only the first of two barriers.

### 3.7 The hook channel is buffered and bounded

`src/hook_client/main.rs:33` and `git-guard/src/hookbroker/mod.rs:46` both set
`MAX_IO = 1024 * 1024`. The broker runs the hook with
`child::run_with_timeout`, which returns a completed `o.stdout`, then writes
`EXIT`, `OUTLEN`, `ERRLEN` and the captured bytes back. Nothing streams.

**Superseded.** That buffering is the defect. Draining
the two streams separately and replaying them as two blocks reordered every
failing report: a CI gate writes its header to stderr and its violation list to
stdout, so the header landed away from its details. The hook broker now uses
`child::run_passthrough` and `WSGH2`, which carries only the exit code; the hook
inherits the caller's descriptors and writes in its own order. `MAX_IO` still
bounds the request and the forwarded stdin. See SPEC-GIT-WSGIT 7.1.

### 3.8 The capless precedent works

`getcap /usr/lib/workspace-guard/hookbin/bash` returns nothing. That binary is
exec'd by real Git as `wsgit` on every hook and succeeds. Capless executables
are reachable from the confined domain; capability-bearing ones are not.

## 4. Findings

### F16. EPERM is the capability-dumb safety check rather than a policy decision

`capabilities(7), "Safety checking for capability-dumb binaries"`:

> When executing a capability-dumb binary, the kernel checks if the process
> obtained all permitted capabilities that were specified in the file
> permitted set, after the capability transformations described above have
> been performed. (The typical reason why this might not occur is that the
> capability bounding set masked out some of the capabilities in the file
> permitted set.) If the process did not obtain the full set of file permitted
> capabilities, then execve(2) fails with the error EPERM.

The transformation rule is
`P'(permitted) = (P(inheritable) & F(inheritable)) | (F(permitted) & P(bounding)) | P'(ambient)`.
With `P(bounding)` empty, `P(inheritable)` empty and ambient empty,
`P'(permitted)` is empty while `F(permitted)` holds six capabilities. The check
fails. **No ACL, ownership or mode change can alter this.** It is a property of
the file's capability set and the caller's bounding set only.

This closes S16. The errno difference recorded in `SPEC-GIT-WSGIT` 13.6 is
explained: EACCES was the missing execute ACL, EPERM is the capability check
that sat behind it. They were two stacked barriers rather than two theories about one
failure. The guest and the host were reporting different layers.

### F17. The nested invocation path exists in code but is unreachable

`main.rs:293` returns `Ok(())` from `check_privileges` for a `wsgit` caller, and
`exec.rs:177` sets `wsgit_target = None` so real Git runs as the calling uid.
`SPEC-GIT-WSGIT` 15.2 describes this as the nested path. It is correct code for
a caller that can never arrive: reaching it requires exec'ing `/usr/bin/git`,
which F16 forbids. The path is not wrong, it is unreachable.

### F18. Multicall normalisation is a real control, so the frontend must stay guarded

`main.rs:353-375` documents the reason: without normalisation,
`git-commit --amend` would reach real Git as `argv[1] = --amend` and slip past
the commit rule, and `git-upload-pack` would be misparsed as a repo path.
`normalize_multicall` rewrites `argv[0] = git-<sub>` into `<sub>` at `argv[1]`
before parsing.

Consequence: pointing the exec path at an unguarded real Git would open a
policy bypass for every subcommand, reachable by any caller who can name the
path. That is a hole rather than a tuning choice.

### F19. Git wires subcommand descriptors directly to the transport

Upstream `send-pack.c`, `pack_objects()`:

```c
po.in = -1;
po.out = args->stateless_rpc ? -1 : fd;
```

`fd` is the connection to the remote. `pack-objects --revs --stdout` writes the
pack **straight to the network descriptor** while the parent feeds revision
parameters into its stdin. The parent never holds the pack.

Upstream `fetch-pack.c`, `get_pack()`:

```c
cmd.in = demux.out;
cmd_name = "index-pack";
strvec_push(&cmd.args, "--stdin");
```

`index-pack --stdin` reads from the sideband demultiplexer, and for keep-pack
the parent reads `index_pack_lockfile(..., cmd.out, ...)` from the child's
stdout **while the child is still running**.

Older `send-pack.c` builds a `rev-list --stdin | pack-objects` pipeline, two
guarded frontends connected by a pipe.

Consequence: a capture-and-return broker cannot carry these. Output must reach
the original descriptor, unbuffered, in order, and input must come from the
original descriptor. A 1 MiB cap (3.7) is also far below a real pack.

### F20. Therefore the channel must pass descriptors rather than bytes

The only design that preserves Git's semantics is to hand the parent the
client's actual stdin, stdout and stderr, and have the parent install them in
the exec'd child. `SCM_RIGHTS` over an `AF_UNIX` socketpair does exactly this.
The existing hook channel is `pipe2`, which cannot carry descriptors.

With descriptor passing there is no relay, no buffering, no size cap, and exit
status and signal death propagate unchanged. It also preserves the pipeline
case: each frontend forwards to its own parent, so a `rev-list | pack-objects`
pipeline becomes two independent brokered execs.

### F21. The specification is stale in two places

`SPEC-GIT-WSGIT` 7 still says a hook that invokes `git` reaches the guard
through the exec-path symlink and the guard sees euid `wsgit`. That is the
unreachable path of F17. The hook broker replaced it in code; the text was
never updated. 15.2 repeats the same assumption for the nested path.

Both must be corrected as part of this work rather than after it.

### F22. Ordinary allows are not audited today

`git-guard/src/block.rs:89`:

```rust
pub(crate) fn should_audit_allowed(subcommand: &str, privileged: bool) -> bool {
    privileged && SUDO_GATED_SUBCOMMANDS.contains(&subcommand)
}
```

`exec.rs:141` calls it, so an allow record is written only for a root-privileged
sudo-gated subcommand (REQ-GGUARD-021a). Every ordinary agent allow is
unrecorded. Blocks, sanitizes and exemptions are recorded; plain allows are not.

That is tolerable while the guard only ever sees the handful of subcommands a
user types. It is intolerable for a broker that approves arbitrary internal
subcommands on Git's behalf. The broker would multiply the number of approved
executions by orders of magnitude and leave no evidence for any of them.

### F23. The sink is root-owned but not kernel append-only

`audit_sink.rs` verifies the parent chain, opens `O_APPEND|O_NOFOLLOW|O_CREAT`
relative to a verified directory descriptor, requires `root:root 0600`, takes an
exclusive flock and fsyncs before close. An agent cannot read, write, truncate
or unlink it. That is strong.

It lacks immutability. Nothing sets `FS_APPEND_FL` (`chattr +a`), so a process
with root privilege can truncate or rewrite existing records. The guard's own
file capabilities are
`cap_chown,cap_dac_override,cap_fowner,cap_setgid,cap_setuid,cap_setpcap,cap_sys_admin`
(3.1) and do **not** include `CAP_LINUX_IMMUTABLE`, so the guard cannot set the
flag itself. Only the installer, running as root, can.

`SPEC-AUDIT` 2.1 already installs auditd rules that watch `chattr` and `setcap`,
so a flag change is itself detectable. That is the hook to build on.

## 5. Options considered

| Option | Mechanism | Policy on subcommands | Streaming | Verdict |
|--------|-----------|-----------------------|-----------|---------|
| A: capless multicall frontend + descriptor-passing exec broker | capless `git` at the exec path forwards argv, env and fds to the caller-domain parent, which runs the full guard engine and execs real Git | preserved, same engine as a top-level invocation | native, fds are the originals | **chosen** |
| B: point the exec path at capless real Git | symlink `/usr/lib/git-core/git` to `sealed/git` | **lost**, F18 bypass | native | rejected: opens a policy hole |
| C: make the guard capless, deliver privilege another way | ambient or inheritable caps | preserved | native | rejected: F4 and the prior inheritable-only delivery already showed this loses `safe.directory` and env hardening |
| D: widen the confined bounding set | keep the caps needed to exec the guard | preserved | native | rejected: defeats the confinement that HG-01 and 3.1 exist to provide |
| E: reuse the hook broker protocol as-is | capture stdout, return it | preserved | **broken**, F19 and 3.7 | rejected: cannot carry a pack |

Option A is the only one that keeps the control intact and follows a pattern
already proven on this host (3.8).

## 6. Chosen design

### 6.1 Components

1. **Capless multicall client** (`src/exec_client/main.rs`), installed as
   `/usr/lib/git-core/git`, with the `git-*` helper symlinks resolving to it.
   Carries no file capability. The wire framing it shares with the hook client
   lives in one module, `src/client_protocol.rs`, included by both binaries with
   `#[path]`; the request shapes differ, the escaping and header bounds do not.
2. **Exec channel**: an `AF_UNIX` socketpair created by the guard parent and
   inherited into real Git, alongside the existing hook pipes. Guard-owned env
   names the descriptor, exactly as `HookChannel::env_entries` does.
3. **Broker dispatch** in the parent: receive argv, the allowlisted env and the
   four descriptors; run the normal guard engine (`normalize_multicall`,
   `parse_args`, `check_categories`, `sanitize`, subcommand rules); then exec
   real Git with the first three installed as 0, 1 and 2, answering on the
   fourth.
4. **Confinement unchanged**: the exec'd child still drops to `wsgit` with an
   empty bounding set inside a policy-protected repo, and still runs as the
   caller outside one. The broker adds a channel and grants no privilege.

### 6.2 Why the parent runs the engine rather than the client

The client is capless and confined. It cannot evaluate policy: the policy tree
is root-owned and the engine needs the caller-domain view. Keeping the engine
in the parent means one implementation, one audit path, and no second place
where a rule could diverge.

### 6.3 Descriptor passing details

- `sendmsg` with `SCM_RIGHTS` carrying exactly four descriptors: 0, 1, 2 and a
  reply socket private to that request. The parent validates the count and
  refuses anything else.
- The parent `dup2`s them onto 0, 1, 2 in the exec'd child and closes its own
  copies. No relay thread.
- The socketpair is anonymous. Reaching another process's descriptor still
  requires ptrace access to it, so inheritance grants nothing beyond what Git
  already gave the client.
- **Correction (2026-12-02, measured).** The earlier claim that the child-facing
  socket end needs the same mode widening as the hook pipes was WRONG. A socket
  inode has no filesystem path, so `open("/proc/self/fd/<n>")` returns `ENXIO`
  (errno 6) at every mode. Probe evidence: `readlink` gives `socket:[200289411]`;
  open fails errno 6 at 0600 and still fails errno 6 after `fchmod 0666`. Pipes
  reopen fine, which is why the hook client's procfs adoption works and this one
  never did. Symptom in production: every brokered exec died with
  `exec client: exec channel: No such device or address (os error 6)`, so
  `git fetch` reported `did not send all necessary objects`.
- **Resolved in implementation:** the client uses the inherited descriptor
  directly (`src/exec_client/raw_fd_io.rs`). `nix::unistd::read` and
  `nix::sys::socket::sendmsg` both take a raw descriptor, so no `unsafe` and no
  ownership transfer are needed. `unistd::write` would demand an `AsFd`, which
  cannot be built from a raw descriptor without `unsafe`. The adapter validates
  `S_IFSOCK` via `fstat` and refuses anything else. No `fchmod` is performed on
  either end. Both ends are `FD_CLOEXEC` in the parent so neither leaks into a
  hook shell; the fork child clears the flag on the client end immediately
  before `execve` (`ExecChannel::pass_to_child`).

- **Correction (2026-12-03, measured): one stream cannot serve concurrent
  clients.** The original design put every response on the shared channel and
  read requests with a 64 KiB `recvmsg` plus a socket-reading line cursor. Git
  runs helpers concurrently on one invocation's channel: `clone` keeps
  `remote-https` alive while `index-pack` runs. Two failures follow. Requests
  interleave on a stream socket, and a cursor that reads again consumes the next
  client's request. Responses are readable by whichever client reads first.
  Symptom in production: `git clone` died with
  `exec client: exec client: response version mismatchresponse version mismatch`
  (the doubled text is two clients each printing the other's error), followed
  by `fatal: index-pack failed`. Fix: `SOCK_SEQPACKET` for message boundaries, a
  per-request reply socket passed as the fourth descriptor, and a parser that is
  a cursor over the single received message. REQ-GGUARD-232.
- **Third defect found while fixing the first two: the parent waited inline.**
  `serve_ready` forked the policy child and blocked in `waitpid` before
  answering. `remote-https` lives for the whole transfer, so `index-pack`'s
  request could never be served while it ran. Message boundaries and private
  replies alone would have turned the corruption into a deadlock. The parent now
  records `(pid, reply socket)`, reaps with `WNOHANG` each turn of the service
  loop, and answers when the child exits. Every exit path drains the remaining
  children so no client is left waiting. Mutation evidence: making the reap
  blocking hangs `reap_pending_keeps_a_running_child_pending` indefinitely.

### 6.4 What is refused

- No channel: the client exits nonzero. Git aborts. There is no alternate path.
- Unknown or malformed request: refused, nonzero.
- Any policy refusal: the same typed error and exit class as a top-level
  invocation, so behaviour is identical whether the user typed `git commit` or
  `git-commit`.

### 6.5 Interaction with the hook broker

Both channels are serviced by the same parent loop (`hookbroker::service` polls
both descriptors). The hook protocol is now `WSGH2` and carries only the exit
code, because the hook writes to the inherited caller descriptors (see 3.7). The
exec protocol gets its own magic (`WSGE1`) and its own request shape, because it
carries descriptors and must not be confused with a hook request. Each channel
keeps its own request counter: a hook flood must not exhaust the exec budget,
and a long fetch must not exhaust the hook budget.

The exec handler forks a **policy child** that installs the received descriptors
and calls the same `run()` as a typed invocation, rather than re-implementing the
engine inside the broker. That keeps one implementation of every rule, one audit
path, and one exit-class mapping (`exit_class::terminate`). It is safe because
the guard is single-threaded: no lock is held at fork, so the child may run the
full engine before `execve`. A second service thread would break that property
and is therefore not used.

### 6.6 Mandatory audit of every brokered decision

The broker approves executions the user never typed. Every one of them is
recorded, allow and deny, before real Git runs.

- **New event rather than a widened old one.** `event=exec-allow` and `event=exec-deny`
  in the existing `git` sink, with the same `v=1|ts=...|exit=...|uid=...|cwd=...`
  grammar and the same REQ-GGUARD-091 percent encoding. `audit_argv_fields`
  already produces `argc`, `argN` and `subcommand`; reuse it so a brokered
  `git-commit --amend` is byte-identical in the log to a typed one.
- **Additional fields** distinguishing a brokered exec from a top-level one:
  `channel=exec`, the normalized subcommand, the requesting client's pid, and
  the parent invocation's correlation id so a whole `git push` can be
  reconstructed from its parts.
- **Fail-closed.** A sink failure returns `GuardUnavailable` and the exec does
  not happen. This is the discipline `audit_sanitize`, `audit_allowed` and
  `audit_exempt` already use, and the opposite of `log::block`, which reports a
  sink failure but still exits. For an approval there is no "still exits"
  option: no evidence, no execution.
- **Denials are recorded too.** A refusal that leaves no trace cannot be
  distinguished from a broker that never ran.
- **No new privilege.** The record is written by the caller-domain parent,
  which already holds the capabilities the sink needs. The capless client
  writes nothing and cannot: it has no access to the sink at all.

### 6.7 Kernel append-only enforcement

F23 shows the sink is agent-proof but not root-proof. Because the broker will
approve a high volume of executions, the log becomes the primary evidence that
the broker did not approve something it should not have. It must survive even a
privileged truncation.

- The installer sets `chattr +a` on each sink file. With `FS_APPEND_FL` the
  kernel permits only appends: no truncate, no overwrite of existing bytes, no
  unlink. Even root must first clear the flag, and clearing it is caught by the
  auditd rules `SPEC-AUDIT` 2.1 already installs.
- The guard cannot set the flag (no `CAP_LINUX_IMMUTABLE`, F23) and must not be
  given that capability: it would also grant `+i` on arbitrary files, which is
  a far larger privilege than the sink needs.
- Sink files are therefore **pre-created by the installer** for every
  provisioned uid, using the same account enumeration
  `guard_fleet_login_accounts` already uses, plus `wsgit`. `open_locked` then
  takes the existing-file path and must **verify `+a` is present**, failing
  closed when the flag is absent. A file that appears without the flag is drift rather than a
  convenience.
- The sink directory gets `chattr +a` as well, so log files cannot be removed or
  renamed while new ones may still be added.
- `guard_wsgit_drift_reasons` gains a check for the flag on the directory and on
  each per-uid file, reported CRITICAL, matching the existing immutable-flag
  drift class in `SPEC-AUDIT` 4.2.

Open question to settle by probe during implementation rather than by assumption:
whether `O_APPEND` plus `FS_APPEND_FL` interacts correctly with the existing
`openat` verification path, and whether a newly provisioned uid can be given a
flagged file before its first invocation. If it cannot, provisioning must create
the file, and that ordering becomes a tested invariant.

## 7. Acceptance gates

New gates, to be added to `SPEC-GIT-WSGIT` 15:

| Gate | Asserts |
|------|---------|
| G17 | the exec-path frontend carries no file capability (`getcap` empty) |
| G18 | an agent `git fetch` completes against the allowed destination |
| G19 | an agent `git push` completes end to end |
| G20 | `git-commit --amend` invoked by path is refused by the commit rule, proving F18 is preserved |
| G21 | a pack larger than 1 MiB transfers, proving F19 and F20 |
| G22 | with no channel present the frontend exits nonzero and Git aborts |
| G23 | the confined child still has an empty bounding set and runs as `wsgit` |
| G24 | a non-fleet uid still cannot execute `/usr/bin/git` (G13 unchanged) |
| G25 | every brokered exec writes an `event=exec-allow` record before real Git runs, with the normalized subcommand and full argv |
| G26 | every brokered refusal writes an `event=exec-deny` record |
| G27 | a sink failure aborts the exec with `GuardUnavailable`; no execution happens without its record |
| G28 | each sink file and the sink directory carry `FS_APPEND_FL`; a truncate or unlink attempt fails even as root, and clearing the flag is caught by the auditd rules |
| G29 | a sink file missing the append-only flag is reported CRITICAL by the drift checker and fails closed at open |

G18 and G19 also close G12, which 15.3 re-opened.

G25 to G29 are not optional additions. A broker that approves arbitrary
subcommands without an immutable record of each approval is a wider attack
surface than the one it replaces, because it moves executions out of the user's
view. The audit is the control that keeps them visible.

## 8. Residual risks

- **R1: descriptor leak.** A leaked socket end could keep a channel open. The
  parent must close the child ends after fork, as `HookChannel::close_child_ends`
  already does. Covered by G22 and a dedicated test.
- **R2: recursion depth.** A subcommand that itself spawns subcommands creates
  one brokered exec per level. Each level is bounded by `MAX_REQUESTS`. A
  pipeline is not recursion, it is siblings. Depth must be measured rather than
  assumed.
- **R3: the `wsgit` execute grant on `/usr/bin/git`.** Applied on the host on
  2026-12-02 to break the deploy cycle. Under the chosen design the frontend is
  capless and reached by exec, while the guard is reached by socket, so this
  grant may be unnecessary. It is execute-only and `other::---` is preserved.
  Decide during implementation whether to keep it; do not leave an unneeded
  grant in place by default.
- **R4: `maintenance` remains non-fatal.** Git treats the maintenance fork as
  optional, so a failure there does not abort a commit. It must still succeed
  after this work; an unreported absence is not evidence.
- **R5: host versus guest.** All measurements here are on the host. The QEMU
  guest has no network, so G18 and G19 cannot be proven there. That limitation
  is already recorded in 15.3 and is not relaxed.
- **R6: audit volume.** A single `git push` brokers several execs, and a fetch
  brokers more. The sink grows faster than it did when only typed commands were
  recorded. Rotation must preserve the append-only flag and must never rewrite
  history; a rotation that truncates is exactly the attack the flag exists to
  stop. Rotation policy is out of scope here and must be designed before the
  volume arrives rather than after.
- **R7: correlation.** Without a parent invocation id the log shows isolated
  execs and cannot answer "which user action caused this approval". The
  correlation field in 6.6 is required rather than decorative.

## 9. Conclusion

Two stacked barriers blocked every Git subcommand from the confined identity:
a missing execute ACL (EACCES) and the kernel's capability-dumb safety check
(EPERM). The first is fixed. The second cannot be fixed by any permission
change; it requires a capless frontend.

The frontend must stay guarded, because multicall normalisation is a real
policy control. It must pass descriptors rather than capture output, because
Git wires subcommand stdout straight to the transport. A capless multicall
client forwarding over an `AF_UNIX` socketpair with `SCM_RIGHTS`, serviced by
the existing caller-domain parent, satisfies both and reuses the pattern
already proven for hooks.

Because the broker approves executions the user never typed, every approval and
every refusal is recorded in the verified root-owned sink before real Git runs,
fail-closed, and the sink is made kernel append-only by the installer so even a
privileged truncation cannot erase the evidence. Ordinary allows are unaudited
today (F22); that gap is closed as part of this work.

Sources: `capabilities(7)` (kernel rule, quoted in F16); upstream `send-pack.c`
`pack_objects()` and `fetch-pack.c` `get_pack()` (descriptor wiring, quoted in
F19); host measurements in section 3; the code paths cited throughout.

## 10. Implementation outcome

Landed in the checkout; deployment and the end-to-end probes are still owed.

| Piece | Location |
|-------|----------|
| Capless exec client | `src/exec_client/main.rs` |
| Shared wire framing | `src/client_protocol.rs` |
| Exec channel, `SCM_RIGHTS` receive, policy child | `git-guard/src/execbroker/mod.rs` |
| Combined hook + exec service loop | `git-guard/src/hookbroker/mod.rs` |
| Channel creation, allow audit, inheritance | `git-guard/src/exec.rs` |
| Capability transition, resource limits, reconcile | `git-guard/src/exec/privilege.rs` |
| Target resolution and CI contract | `git-guard/src/exec/contract.rs` |
| `exec-allow` / `exec-deny` records | `git-guard/src/log.rs` |
| Append-only verification at open | `git-guard/src/audit_sink.rs` |
| Guard-owned `GIT_EXEC_PATH` injection | `git-guard/src/exec_env.rs` |
| Client install, capless assertion | `scripts/lib/guard-wsgit.sh` |
| Exec-path frontend install | `scripts/lib/guard-host-exec.sh` |
| Sink pre-creation and `chattr +a` | `scripts/lib/guard-install-audit.sh` |
| Frontend and sink drift | `scripts/lib/guard-drift.sh` |
| Regressions 16, 18, 19 | `tests/shell/11-regression.bats` |
| Regressions 17, 22, 23 (audit sink provisioning) | `tests/shell/31-audit-sink-provisioning.bats` |

Decisions taken during implementation that the design above left open:

- **Policy child rather than an in-parent engine call.** `execve_real_git` ends in
  `std::process::exit`, so the broker cannot call it in the parent. Forking a
  child that runs the same `run()` preserves every rule and the exit-class
  mapping without a second implementation.
- **Channel for every caller.** The frontend is capless for root too, so root's
  own subcommands need it. Each invocation owns its socketpair; nesting is
  recursive and bounded by Git's process tree.
- **Repo-selecting variables are never forwarded.** The parent injects
  `GIT_DIR` from its own resolution. A forged value cannot aim the brokered Git
  at a repository the engine never checked.
- **`exec.rs` split by responsibility.** It exceeded the 512-line bound once the
  channel was added. `privilege` and `contract` are now separate modules with
  re-exports, so callers keep one import site. No code was compacted to fit.

Still owed: operator deploy, then G18/G19/G21 end-to-end probes, the G20
`git-commit --amend` probe, and the root-side proof that truncate and unlink fail
on the sealed sink (G28).

## 11. F24: the sticky-directory `O_CREAT` refusal blocked every root commit

Found while trying to land the work above. A root `git commit` passed every
pre-commit gate (including Cargo Clippy, which the agent cannot run) and then
failed at the final message write:

```
fatal: could not open '.git/COMMIT_EDITMSG': Permission denied
```

### 11.1 What the evidence ruled out

| Observation | Ruled out |
|-------------|-----------|
| `EACCES` rather than `EPERM` | The S16 capability-dumb exec barrier. |
| Root `CapEff/CapPrm/CapBnd = 000001ffffffffff`, `NoNewPrivs 0` | A confined or capability-stripped caller. |
| AppArmor `unconfined`, no relevant denials | A MAC policy refusal. |
| Widening the file to `0666` did not help | A mode-bit DAC denial. |
| `lsattr` showed `--------------e-------` | A persistent `chattr +i`. |
| Direct `touch` on the path succeeded | A blanket write refusal on the inode. |
| The same process created `.git/index.lock` | A directory-level or filesystem-wide refusal. |

`strace` isolated the failing syscall:

```
openat(AT_FDCWD, ".git/COMMIT_EDITMSG", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 EACCES
```

`touch` uses `utimensat`, which carries no `O_CREAT`. That single difference
explained why one worked and the other did not.

### 11.2 The rule

`fs.protected_regular` is `2` on this host. `.git` is `1775 root:root`: sticky,
and group-writable because the group permission bits are the POSIX ACL mask and
the design requires `mask::rwx`. `COMMIT_EDITMSG` was `wsgit:wsgit`.

`may_create_in_sticky` returns `-EACCES` for `O_CREAT` on an existing file when
the directory is sticky, the file owner differs from the directory owner, the
caller's fsuid differs from the file owner, and the directory is world-writable
or (group-writable and `protected_regular >= 2`). Capabilities and mode bits are
irrelevant to it.

Root was neither the file owner nor the directory owner, so root was refused.
Agent commits worked because real Git runs as `wsgit`, which owned the file.
`index.lock` worked because a newly created file is owned by its creator.

This is a latent defect in the ownership split rather than a regression from the exec
frontend. It was invisible because root commits had never been attempted: the
agent's own commit path was blocked earlier, by the clippy toolchain resolution.

### 11.3 Resolution

Mutable state becomes root-owned with a named `wsgit` ACL grant. Equal file and
directory owners exempt the check for every caller; `wsgit` keeps write access
through the ACL. Recorded as REQ-GGUARD-224, SPEC-GIT-WSGIT 4.2/4.8, ADR-0001
decision 5 as amended, and gate G30.

| Piece | Location |
|-------|----------|
| Mutable file/dir ACL builders | `git-guard/src/gitacl.rs` |
| Root ownership + grant walk, owner/mode/grant check | `git-guard/src/gitown/mod.rs` |
| Ownership tests | `git-guard/src/gitown/tests.rs` |

`gitown.rs` exceeded the 512-line bound once the check grew, so it became
`gitown/mod.rs` plus `gitown/tests.rs`, matching the `hookbroker` and `execbroker`
layout. No code was compacted to fit.

The `gid` parameter disappeared from `gitown::apply` and `gitown::check`: mutable
state is `root:root`, so the provisioned `wsgit` gid is no longer an input. Both
callers (`gitdir.rs`, `reconcile.rs`) were updated.

Rejected alternatives are tabulated in SPEC-GIT-WSGIT 4.8. Each weakens an
existing control: lowering the sysctl, removing the sticky bit, dropping the
group-write bit (impossible while the mask is `rwx`), or dropping root's Git to
`wsgit` for mutable-only subcommands.

### 11.4 Consequence for the deploy cycle

The cycle was: agent commit blocked by clippy toolchain resolution; the fix
committed upstream but undeployed; `deploy-ci` fetches as the agent, which is
blocked by S16; `deploy-guard` needs a commit. A root commit was the one path
that needed no push and no fetch, and F24 blocked it.

With F24 resolved, a root commit can land the work, and `deploy-guard` with no
`--rev` deploys local HEAD. That breaks the cycle without weakening any control.

## 12. F25: an unbound identity constant aborted the deploy

### 12.1 Symptom

`make deploy-guard` published the release and then died:

```
/var/lib/workspace-guard/deploy/current/scripts/lib/guard-install-audit.sh: line 71: GUARD_WSGIT_USER: unbound variable
make: *** [Makefile:366: deploy-guard] Error 1
```

### 12.2 Cause

`scripts/deploy-guard:314` sources `lib/guard-install-audit.sh` standalone and
calls `guard_install_audit_sinks` at `:315`, before any installer runs.
REQ-GGUARD-222 added the `wsgit` sink at `guard-install-audit.sh:70-74`, which
reads `$GUARD_WSGIT_USER`. That constant was defined only in
`lib/guard-drift.sh:9-11`, which `deploy-guard` never sources.
`lib/guard-wsgit.sh` listed it as a parent dependency at line 6 and never defined
it. Under `set -u` the deploy aborted.

`guard_fleet_login_accounts` lives in `guard-wsgit.sh:63`, so the fleet
enumeration at line 67 succeeded. Only the constant was missing.

### 12.3 Why the gates missed it

Regression 17 asserted source text only. No test executed
`guard_install_audit_sinks` through the `deploy-guard` source path, so a symbol
that resolves under `install-git-guard` and fails under `deploy-guard` was
invisible to the suite.

### 12.4 Fix

| Change | Location |
|--------|----------|
| Identity constants defined once | `scripts/lib/guard-wsgit.sh` |
| Drift lib sources them instead of copying | `scripts/lib/guard-drift.sh` |
| Standalone agent helper requires the unit-supplied identity | `scripts/lib/guard-ssh-agent.sh` |
| Installer writes the identity into the systemd unit | `guard_provision_wsgit_agents` |
| Executing regression for the standalone path | `tests/shell/31-audit-sink-provisioning.bats` regression 22 |

`guard-ssh-agent.sh` is installed as a standalone copy at
`/usr/lib/workspace-guard/guard-ssh-agent`, so it sources no repo lib at runtime.
Its duplicated `${GUARD_WSGIT_USER:-wsgit}` default was removed: the installer
writes `Environment=GUARD_WSGIT_USER=` into the unit from the single source, and
the script requires it with `${GUARD_WSGIT_USER:?}`.

Regression 22 runs the real path under `set -euo pipefail`, sources the audit lib
alone, calls the function, and asserts the `wsgit` sinks exist. It answers a
distinct uid for the Git identity because the harness `id` fixture always
reports 0, which would hide the `wsgit` sink behind the root one.

### 12.5 Second symptom, one cause

`git clone` failed with `fatal: cannot exec 'index-pack': Operation not
permitted`. The abort at `:315` preceded `:317 install-git-guard
install-host-exec`, which reaches `guard_install_exec_client`
(`guard-host-exec.sh:296`). The live exec path stayed the previous symlink
`/usr/lib/git-core/git -> /usr/bin/git`, so `index-pack` resolved to the
capability-bearing guard and the confined identity's empty bounding set produced
EPERM (F16). There is no second defect. Completing the deploy installs the
capless client and closes S16.

### 12.6 Partial-deploy state

`deploy-guard` publishes the candidate to `$CURRENT` and removes `$OLD` at lines
297-307, before the installers run. An abort therefore leaves a published release
with no installed artifacts. The re-run reconciles:
`guard_install_audit_sinks` clears and restores the append-only flag transiently,
and REQ-GGUARD-148 requires the deploy to be idempotent.

---

## 13. F26: a second installer chowned the sealed audit directory

### 13.1 Symptom

With F25 fixed, the deploy reached the shell-guard install and then aborted:

```
==> installing dash guard at /usr/bin/dash (real: /usr/lib/workspace-guard/sealed/dash)
chown: changing ownership of '/var/lib/workspace-guard/audit': Operation not permitted
WARN: rolling back: restoring /usr/bin/bash from /usr/lib/workspace-guard/sealed/bash
make: *** [Makefile:366: deploy-guard] Error 1
```

The abort landed after `/usr/bin/bash` had been replaced, so the rollback path ran
and the host kept a published release with a partially installed shell guard.

### 13.2 Cause

Two installers owned the same directory invariant.

| Step | Location | Effect |
|------|----------|--------|
| Sink provisioning | `scripts/deploy-guard:315` | `guard_install_audit_sinks` seals the directory `chattr +a` |
| Shell install | `scripts/install-shell-guard:425-427` | `install -d`, `chown root:root`, `chmod 0750` on that same directory |

The kernel refuses `chown` and `chmod` on an append-only inode, even for a caller
holding `CAP_CHOWN` and `CAP_FOWNER`. Clearing the flag requires
`CAP_LINUX_IMMUTABLE`, which the installer has and the guard deliberately lacks.
The second installer never cleared it, so the reconcile returned EPERM.

The authoritative lib already handled the rule for its own directory and for every
per-UID sink file. `install-shell-guard` carried a separate copy of the directory
step that predated the sealing, and the per-file loop below it did clear the flag.
Only the directory step was wrong.

### 13.3 Why the gates missed it

The suite exercises `install-shell-guard` against a fresh `SHG_ROOT` tree, where
the directory carries no flag. No test ran the two installers in the deploy order
against an already-sealed directory, so the second owner of the invariant was
never observed in the state that breaks it.

### 13.4 Fix

| Change | Location |
|--------|----------|
| One shared directory helper | `guard_secure_audit_dir` in `scripts/lib/guard-install-audit.sh` |
| Sink provisioning calls the helper | `guard_install_audit_sinks` |
| Shell install calls the helper | `scripts/install-shell-guard` |
| Executing regression, drift and no-drift | `tests/shell/31-audit-sink-provisioning.bats` regression 23 |
| Single-boundary assertion | regression 23 companion test |
| Append-only flag modelling in the `chattr` fixture | shell test harness |

The helper creates the directory, compares ownership and mode, and returns without
touching anything when both already match. On drift it clears `+a`, corrects
ownership and mode, then restores `+a`. The parent directory is reconciled
independently, so a parent that drifts while the sink directory does not is still
corrected.

The mode comparison normalizes the octal spelling: `stat` reports `750` while
`install-shell-guard` passes `0750`. A literal string comparison treats those as
permanent drift and toggles the flag on every redeploy, which is the failure mode
the helper exists to prevent. Regression 23 asserts both spellings are idempotent.

The `chattr` fixture previously modelled only `i`. It now flips one flag letter and
preserves every other recorded flag, so a path can carry both immutability and
append-only across installers.

### 13.5 Test-file split

`tests/shell/11-regression.bats` reached 477 lines and regression 23 pushed it past
the 512-line gate. Regressions 17, 22 and 23 moved to
`tests/shell/31-audit-sink-provisioning.bats`, which owns the audit sink
provisioning boundary. The remaining file stays at 443 lines. Regression numbers
are preserved so the requirement traceability holds.

---

## 14. F27: an inherited parent path hijacked script self-location

### 14.1 Symptom

`make test-shell` could not start:

```
bash: /projects/WORKSPACE-GUARD/scripts/podman/run-shell-tests-in-container.sh: No such file or directory
make: *** [Makefile:278: test-shell] Error 127
```

### 14.2 Cause

`SHG_SCRIPT_PATH` is injected by the shell guard for a memfd-staged script and is
inherited by every child. SPEC-SHELL-GUARD 9 requires the `case`-guarded form:

```bash
_SELF="${BASH_SOURCE[0]:-$0}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}";; esac
```

Three scripts used the blanket form instead, so a script exec'd by path adopted
the ambient value:

| Script | Consequence |
|--------|-------------|
| `scripts/podman/run-shell-tests.sh:4` | `PROJECTS_ROOT` resolved one level too high, mounting the wrong tree at `/projects` |
| `scripts/install-shell-guard:45` | `SCRIPT_DIR` wrong, so every `lib/` source resolves against the parent's directory |
| `scripts/deploy-guard:36` | `$SELF` feeds the reviewed-sha provenance check at `:196`, so the check hashes the wrong file |

The third is the security-relevant one: a provenance gate that verifies a
different file than the one being deployed grants nothing.

### 14.3 Fix

All three now use the `case`-guarded form. The contract comment in
`src/shell_guard/main.rs` taught the blanket form and was corrected to match the
spec. Regression 24 rejects the blanket form anywhere under `scripts/` and proves
by execution that a parent publishing its own path leaves a child exec'd by path
resolving its own directory.

---

## 15. F28: the broker service loop swallowed the Git exit code

### 15.1 Symptom

With F26 and F27 fixed, the deploy installed the shell guard, the git guard, and
the capless exec client, then failed its own delivery check:

```
[INFO] Capless exec client installed at /usr/lib/git-core/git
[INFO] Guarded git exec path: /usr/lib/git-core/git is the capless exec client
[ERROR] git --version as agent failed (rc=1): git version 2.43.0
[ERROR] runuser git-version check failed for agent (host-exec delivery)
[ERROR] host-exec capability delivery failed: rolling back
```

The output is correct. Only the exit code is wrong.

### 15.2 Cause

Two owners reaped the same child.

`hookbroker::service` polls the Git child with `waitpid(child_pid, WNOHANG)` to
decide when to stop serving. `WNOHANG` on an exited child **reaps** it and returns
`Exited(_, code)`. The match arm was `_ => return`, which discarded the status.

`exec.rs` then called the blocking `waitpid(child_pid, None)`. The child was
already reaped, so the call returned `Err(ECHILD)`, which fell into the `_` arm
and called `std::process::exit(1)`.

Every guarded invocation that reached the service loop therefore exited 1
regardless of what Git did, violating REQ-GGUARD-100. `git --version` was simply
the first place the deploy checked a code.

### 15.3 Why the gates missed it

The broker tests cover request parsing, descriptor passing, and audit records.
None spawned a child and asserted the code that came back out of the service
loop, and no test ran the guard end to end against a real Git with file
capabilities installed. The delivery check in `guard-host-exec.sh` is the only
place that observes a real exit code, and it runs as root during a deploy.

### 15.4 Fix

| Change | Location |
|--------|----------|
| Service loop returns the reaped status | `git-guard/src/hookbroker/mod.rs` |
| Caller uses that status, waits only when nothing was reaped | `git-guard/src/exec.rs` |
| Executing regression, known nonzero code | `git-guard/src/hookbroker/tests.rs` |
| Executing regression, no-channel path stays reapable | `git-guard/src/hookbroker/tests.rs` |

`service` now returns `Option<WaitStatus>`. `Some(status)` is the authoritative
outcome; `None` means the loop returned without reaping, and the caller performs
the blocking wait itself. The non-capability build keeps its own wait.

The first regression spawns `/bin/sh -c 'exit 7'`, runs the loop with an exec
channel, and asserts `Exited(_, 7)`. It then asserts `Child::wait` errors, which
is the `ECHILD` the old code turned into exit 1. The second regression runs the
loop with no channels, asserts `None`, and reaps the child itself.

### 15.5 Rollback state

The failed delivery check rolled the git guard back. `/usr/bin/git` is stock Git
again with no file capability, and its diversion was removed. The
`/usr/lib/git-core/git` diversion could not be removed because the capless client
occupies the path, so `dpkg-divert --rename --remove` refused to overwrite it.
That path keeps the client, which is the intended end state; the next deploy
reconciles the diversion and reinstalls the guard at `/usr/bin/git`.

---

## 16. F29: the stranded exec client broke every Git helper dispatch

### 16.1 Symptom

Section 15.5 assumed the leftover client was harmless. The client breaks every
helper dispatch. With the guard rolled back, root could neither commit nor push:

```
exec client: WORKSPACE_GUARD_EXEC_FD is not set
error: failed to push some refs to 'github.com:Independent-AI-Labs/WORKSPACE-GUARD.git'
guard-deploy-stage: checkout has tracked changes; commit or stash them before deploying
```

`/usr/bin/git --version` still worked, which hid the fault: `--version` forks
nothing.

### 16.2 Cause

Every `git-*` helper in `/usr/lib/git-core` is a symlink to `git` in that same
directory. Git resolves helpers through its exec path, so with the capless client
occupying `/usr/lib/git-core/git`, each helper dispatch runs the client. The
client requires `WORKSPACE_GUARD_EXEC_FD`, which only the guard sets when it
brokers a child. Stock Git supplies nothing, so the client exits 126.

The client is only usable behind the guard. Installing it is therefore a
two-part change: the guard at `/usr/bin/git` and the client at the exec path.
Rollback undid the first part and failed the second.

`_restore_git_core` removed the exec path entry only when it was a symlink:

```bash
if [[ -L "$core" ]]; then rm -f "$core"; fi
```

That test dated from the previous design, where the exec path held a symlink to
the guard. The capless client is a regular file, so it survived. The next step,
`dpkg-divert --rename --remove`, refuses to rename a different file onto an
occupied path, so the diversion stayed active and the client stayed in place.

### 16.3 Why the gates missed it

The `dpkg-divert` fixture modelled `--remove --rename` as an unconditional
`mv "$target" "$path" || true`. Real dpkg-divert refuses that overwrite. The
fixture therefore reported success for the exact operation that fails on the
host, and no test exercised `_restore_git_core` at all.

### 16.4 Fix

| Change | Location |
|--------|----------|
| Remove a regular-file client as well as a symlink | `scripts/install-git-guard` `_restore_git_core` |
| Fail explicitly when the divert removal cannot rename | `scripts/install-git-guard` |
| Restore only when a restore source exists | `scripts/install-git-guard` |
| Fixture models the real overwrite refusal | `tests/shell` dpkg-divert fixture |
| Fixture accepts the subcommand in any flag position | `tests/shell` dpkg-divert fixture |
| Executing regression on a regular-file client | `tests/shell/11-regression.bats` regression 25 |

`_restore_git_core` and `_git_core_divert_is_active` now take the exec path and
the diverted target as optional arguments and use the real paths when no argument
is given, so the restore can be exercised against a fixture. `install-git-guard`
returns before its mode dispatch when sourced, which is what lets the suite call
the helper.

The restore removes the occupant only when a diversion or a diverted copy can
put the real binary back, then verifies the path exists afterwards. A failed
divert removal fails the restore explicitly.

### 16.5 Host repair

The stranded client and its diversion were cleared by a one-off operator script
so root could commit the fix. That script removes the client, removes the
diversion, and verifies `/usr/lib/git-core/git --version` before committing. It
changes no ownership, ACL, capability, or policy. The next deploy reinstalls the
guard and the client from the published release.

## 17. F32: the sticky bit refused the confined index rename

### 17.1 Symptom

After F24 made mutable git-dir state root-owned, every agent commit failed:

```
fatal: unable to write new index file
```

`git add -A` returned 128 in both WORKSPACE-GUARD and WORKSPACE-CI. Root commits
were unaffected by this particular rule.

### 17.2 Measurement

A root-owned directory at `1775`, a root-owned victim file, and a caller that
owns neither and holds no capability:

| Caller | rename over the root-owned victim |
|--------|-----------------------------------|
| root with full capabilities | 0 |
| root with an empty capability set | 0 |
| a foreign uid with an ACL grant | `EPERM` |

Root succeeds because it owns the **directory**. The foreign uid owns neither
the directory nor the victim.

### 17.3 Cause

`check_sticky` exempts caller-owns-directory, caller-owns-victim and
`CAP_FOWNER`. It has no `inode->i_uid == dir->i_uid` exemption, unlike
`may_create_in_sticky` (§11). Git writes the index by creating `index.lock` and
renaming it over `index`, so the confined identity hit the refusal on every
commit.

F24 therefore fixed `O_CREAT` and broke `rename`. The two rules cannot both be
satisfied while `.git` is sticky: the first forces root-owned mutable state, the
second then refuses the confined rename of it.

### 17.4 Alternatives measured and rejected

| Alternative | Result |
|-------------|--------|
| `wsgit`-owned mutable state | Reinstates the §11 `O_CREAT` refusal for root. |
| `wsgit`-owned `.git` | Root's Git child is loaned only `cap_dac_override`, so root's rename would need `CAP_FOWNER` and fail. |
| Loan `cap_fowner` to the Git child | `check_sticky` would then exempt policy paths too, defeating the protection. |
| Lower `fs.protected_regular` | Weakens system-wide hardening; the host value is 2, provisioned and outside guard ownership. |
| Give the guard `CAP_LINUX_IMMUTABLE` | It could clear the audit sink's `+a` and truncate the evidence (REQ-GGUARD-222). |

### 17.5 Fix

`.git` mode `0o775`, no sticky bit. Policy paths sealed immutable by the
installer, whose name list mirrors `gitown::POLICY_NAMES`. `gitown::check`
reports an unsealed policy path as drift naming `sudo make deploy-guard`; the
guard reads the flag and never sets it. `reinstall-hooks` lifts the hooks
directory seal for its write and restores it on the RETURN trap.

Regression 26 proves the kernel rule live: the same rename that fails with
`Operation not permitted` at `1775` succeeds at `0775`. Regression 28 proves the
installer seals `config`, `hooks` and `info` and leaves `HEAD` and `objects`
writable.

Residual: a repository created after a deploy is unsealed until the installer
walks it again. `gitown::check` reports it; `apply` does not fail closed on it,
because that would refuse every fresh clone. The remedy is the operator's
`sudo make deploy-guard` or `install-hooks`, which every CI-contract repository
already requires.

## 18. F34: a hook subprocess closed the broker descriptor

### 18.1 Symptom

A root `git commit` passed the shell gates and died at the first Python gate
with exit 126. `ci_check_banned_words` reported only `exit status 126`, because
`discover.py` discarded the subprocess stderr.

### 18.2 Measurement

The same `git` invocation from a hook environment, with the channel descriptor
inherited:

| Caller | Result |
|--------|--------|
| shell | request brokered, `exec-allow` recorded |
| `subprocess.run(..., close_fds=False)` | request brokered |
| `subprocess.run(..., close_fds=True)` | `exec client: exec channel fstat: EBADF`, exit 126 |

`close_fds=True` is Python's default. The audit sink held zero `exec-deny`
records for the failure: the broker never refused, the client died before
sending.

### 18.3 Cause

Git prepends its exec path to a hook's `PATH`. `GIT_EXEC_PATH` is dropped for
every caller (`child_env.rs`) and injected only for the confined one
(`exec_env.rs`), so a privileged hook resolved `git` to the capless exec client.
A shell keeps the inherited descriptor; Python closes it.

Before the capless frontend, the exec path held a symlink to the guard, which
needs no descriptor. The frontend introduced the dependency for every hook
caller, and only the confined caller was given a `PATH` that avoids it.

### 18.4 Fix

Two layers:

- The hook channel is created for a privileged in-scope caller, and the
  privileged child gets the hook client `PATH`, so hooks run in the caller
  domain where `git` is the guard (REQ-GGUARD-233, SPEC 7.4). This removes the
  descriptor dependency for every hook caller. Python is one instance of that class.
- WORKSPACE-CI passes the channel descriptor explicitly at its Python `git`
  call sites (`ci/git_channel.py`, `pass_fds`), and `discover.py` surfaces the
  subprocess stderr so a client diagnostic is never hidden behind a bare exit
  code.

### 18.5 The landing cycle

Every generation from the capless frontend onward has both commit paths broken:
root by §18, agent by §17. A fix needs a commit, a commit needs a working hook,
and a working hook needs a deployed fix. `run-deploy-ci` refuses a dirty source
tree and clones `origin/main`; `deploy-guard` requires `HEAD == origin/main`.
`config/shared_paths.yaml` is compiled in by `build.rs`, so no runtime policy
knob exists.

The sanctioned recovery is a reviewed-ancestor deploy: `sudo make deploy-guard
REV=<ancestor>` (CI Article I §3, DECISION-REVIEWED-ANCESTOR-ROLLBACK-2026-08-24).
At the generation before the capless frontend the exec path is a guard symlink
and mutable state is `wsgit`-owned, so an agent commit succeeds and a root push
succeeds. `_restore_git_core` is not an alternative: it is a rollback step whose
three callers all restore stock `/usr/bin/git` or strip sidecars
(REQ-GGUARD-229), and calling it alone produces a state no sanctioned flow
produces.

### 18.6 Verification gap

The deploy that shipped the frontend passed functional verification with a
client that failed every real invocation, because verification ran only
`git --version` and `rev-parse`.

A throwaway-repo commit probe was added for this and then removed. Any repo
under the recorded workspace root is subject to the full CI contract, so the
probe's repository needed real `generate-hooks` output, root-owned policy files
and a passing gate suite. Satisfying that means scaffolding a whole CI project
inside the deploy, and the first attempt hand-wrote a hook instead, which the
guard correctly refused. The gap is recorded here; the executing regressions
and real operator commits are the evidence for these paths.

## 19. F35: root had no stash path, and the structural exemptions were dead

### 19.1 Symptom

The reviewed-ancestor bootstrap needed a clean tracked tree. `sudo git stash
push -u` failed:

```
BLOCKED: /usr/lib/git-core/git update-index -z --add --remove --stdin
Cannot save the untracked files
```

Without `-u` it failed the same way on
`update-index --ignore-skip-worktree-entries -z --add --remove --stdin`
("Cannot save the current worktree state"). AGENTS.md documents `sudo git
stash` as the operator's sanctioned snapshot path. It was impossible.

### 19.2 Cause

`stash` is `sudo_gated` (`config/git_guard_subcommands.yaml:45`), so root passes
the top level. The builtin then forks plumbing that is in `blocked` (`:29-39`),
denied even for root. `block.rs` returned `Blocked` for that category with no
structural exemption. The two observed verbs are `stash_untracked` and
`stash_working_tree` in git's `builtin/stash.c`.

### 19.3 Second cause, found by reading the probe

The exemptions that already exist could never fire through the exec frontend.
`child.rs::read_ppid()` read `/proc/self/status`. A brokered exec runs the engine
in a policy child forked by the guard parent, so `PPid` names the guard, never
the sealed Git that issued the command. `main.rs` passed no brokered context
into `check_categories`.

That kills REQ-GGUARD-064 (pull-generated rebase), REQ-GGUARD-183 (internal
`stash create`/`apply` on a non-fast-forward merge) and REQ-GGUARD-184 (submodule
pin checkout/fetch) for every brokered invocation.

### 19.4 Fix

| Change | Location |
|--------|----------|
| Subject-aware parent probe | `child.rs::read_ppid_of(client)` |
| Client pid threaded from the brokered context | `main.rs::run`, `block.rs`, `fetch.rs` |
| Plumbing exemption for a sealed porcelain parent | `child.rs::internal_plumbing_approved`, `block.rs` blocked branch |

The exempt set is index and object plumbing only: `update-index`, `update-ref`,
`read-tree`, `write-tree`, `commit-tree`, `checkout-index`, `merge-index`,
`merge-file`. `reset`, `clean`, `gc`, `prune` and the other porcelain-equivalent
verbs stay blocked. The approved parents are `stash`, `merge`, `rebase`, `am`,
`pull`.

The config block list is unchanged. The authorization is structural, so the
policy and attack-surface matrices keep asserting that a caller-typed plumbing
verb is denied, and they stay green without edits.

### 19.5 Why the structural argument still holds

`sealed/git` is root-owned and execute-only for the Git identity, so only the
guard can launch it, and its argv is the caller's already-validated command. An
agent cannot reach a sealed `stash` parent because the guard denies `stash` to
non-root. A caller-typed plumbing verb has a shell parent. The client pid comes
from `SO_PEERCRED` on the inherited socketpair, so it is unforgeable and provably
a descendant; an unreadable pid denies rather than resolving to self.

### 19.6 Bootstrap without stash

The tracked-wipe the operator already has (`sudo git restore --source=HEAD
--staged --worktree :/`) is sudo-gated and forks no blocked plumbing, so the
ancestor deploy does not depend on this fix. The worktree was saved as
`git diff HEAD` plus a copy of the one new file before the wipe, and re-applied
afterwards.

## 20. F36: the F35 repair identified the wrong process

### 20.1 Symptom

An agent ran `git merge --no-ff --no-commit v3.0.0` on a non-protected branch
of an in-scope repository. The merge itself passed. Its internal snapshot did
not:

```
BLOCKED: /usr/lib/git-core/git stash create
fatal: stash failed
```

The deployed release was `cd3fdc2`, which already contained the 19.4 repair.

### 20.2 Cause

19.5 states that the client pid "comes from `SO_PEERCRED` on the inherited
socketpair, so it is unforgeable and provably a descendant". That is false. On
a `socketpair` the kernel records the credentials of the process that created
the pair, on both ends. The guard creates the pair, so `SO_PEERCRED` answered
with the guard's own pid for every request. `read_ppid_of(client)` then read the
guard's parent, a shell, and every structural exemption denied.

The unit test asserted `req.client == std::process::id()`. Creator and sender
were the same process there, so the test passed while proving the bug.
Regression 30 greps source. Nothing executed a real non-fast-forward merge.

Measured: `execbroker::sender_tests::so_peercred_on_a_socketpair_names_the_creator_not_the_sender`
forks a real sender and asserts the peer pid equals the creator and differs
from the sender.

A second defect sat behind the first and was not reached: the probe read
`/proc/<ppid>/exe` of the sealed Git, which runs as `wsgit`. That needs
ptrace-read access the guard does not hold for another uid. This was reasoned
from the capability set and has never been measured.

### 20.3 Fix

| Change | Location |
|--------|----------|
| Per-message sender from `SCM_CREDENTIALS`, `SO_PASSCRED` on the server end | `execbroker/request.rs::recv_packet`, `ExecChannel::new` |
| Record the forked sealed Git and its validated subcommand | `ExecChannel::bind_launched`, `exec.rs` |
| Attest a parent only for that Git's direct child | `ExecChannel::sender_parent_op` |
| Bind the attestation to the parent's repository | `lineage::SealedParent::attest` |
| Engine decisions take an `Issuer`; an unattested brokered request is denied | `lineage.rs`, `child.rs`, `block.rs`, `fetch.rs` |

REQ-GGUARD-239 records the requirement. No policy list changed.

### 20.4 What was tightened on the way

The original design, had it worked, would have authorized any brokered request
whose sender's parent was a sealed Git running an approved porcelain, whatever
repository the request named and whatever domain that Git ran in. Two limits
are new:

- Nothing is attested when Git runs as the calling uid (out of scope). There a
  caller-written hook is a direct child of Git.
- A request aimed at a different repository carries no parent.

19.5 also says an agent cannot reach a sealed `stash` parent. With REQ-GGUARD-183
working, an agent's merge does fork a sealed `stash create`, and that child's
index plumbing is authorized by REQ-GGUARD-236. That is the intended chain
(merge, stash create, update-index); the verb gate still limits it to `create`
and `apply`.

### 20.5 Evidence and what is still owed

- Cargo unit suites green in both feature modes: 536 and 359 passed.
- `fmt` and `clippy -D warnings` green in both feature modes.
- Guest, 2026-12-27, QEMU, git 2.43.0, guard built from the tree under test: the
  G36 block of `scripts/podman/e2e-wsgit-surfaces.sh` passed as a non-root agent.
  Clean and dirty `merge --no-ff` completed, a diverged `pull --rebase` replayed
  the local commit, and typed `stash`, plumbing and `rebase --onto` stayed
  blocked. The audit log shows `stash create`, `update-index` and
  `rebase --no-autostash --onto` allowed as brokered children.
- That run executed the script header and the G36 block only. The gates before
  it were skipped, because the full run does not reach G36 (20.6).
- The probe repositories need the installer's ACL and immutable policy paths.
  Without the immutable flag the merge is authorized but the post-exec reconcile
  fails it with exit 74.
- Owed: G36 inside a complete `make test-vm-guard` run.
- The REQ-GGUARD-064 `pull --rebase` vector moved from `e2e-host-exec.sh` to G36.
  The old fixture is out of scope, where nothing is attested any more.

### 20.6 Why `make test-vm-guard` does not pass

None of these comes from the 20.3 change.

| # | Break | State |
|---|-------|-------|
| 1 | The default ACL on `.vms` makes the guest's private SSH key 0644, so ssh ignores it | Open (WORKSPACE-VM). Avoided with `WS_VM_DIR` on a directory without that ACL |
| 2 | The guest script runs `install-shell-guard` from the checkout; its provenance gate accepts only the published release | Open, operator decision (WORKSPACE-VM `a04a58d`) |
| 3 | `e2e-host-exec.sh` never built the release hook and exec clients the installer needs | Fixed: `make build-guard-clients` |
| 4 | `git pull` that must transfer objects from a local-path remote fails: remote-side `pack-objects` reports `bad object` | Fixed: section 20.7 |
| 5 | G9: in-scope `git init` gets `Permission denied` when the parent directory has no `wsgit` ACL | Open |

With break 4 fixed, `e2e-host-exec.sh` passes `pull --ff-only` and the policy
matrix, then stops at break 5.

### 20.7 Break 4: the leaked `GIT_DIR`

The broker names a request's repository to the policy child by setting `GIT_DIR`
in that child's own environment. The child then runs the engine, launches real
Git and serves that Git's requests from the same process, with the value still
set. `rev-parse` honors an ambient `GIT_DIR` over `-C <dir>` and over the cwd.

Under `git pull` the chain is pull, fetch, upload-pack, pack-objects. The fetch
guard held the clone's `GIT_DIR`, so it resolved upload-pack's source operand to
the clone. pack-objects then looked for the source's commit in the clone:
`bad object`. A top-level `git fetch` has no broker above it and no leaked value,
which is why it worked.

Fix: `execbroker::prepare` removes `GIT_DIR` from a brokered guard's own
environment once the value is resolved and copied into real Git's environment.
A typed invocation keeps the value its caller set.

Evidence, 2026-12-27:

- `a_brokered_guard_does_not_leak_its_git_dir_into_its_own_requests` failed
  before the fix and passes after it.
- QEMU guest, git 2.43.0: `e2e-host-exec.sh` `pull --ff-only` passed out of
  scope. The G36 block, run on its own, passed a diverged `pull --rebase` in
  scope with no earlier fetch, so the pull transferred the objects.

Known limit, from reading the code: a nested request without a location operand
resolves from its cwd. If a caller sets `GIT_DIR` to one repository and runs
`git pull` inside another, the nested helpers of its fetch resolve to the cwd
repository. `--git-dir` already behaved this way. The engine still checks
whatever repository results.
