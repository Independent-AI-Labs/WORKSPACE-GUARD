# Specification: dedicated Git execution identity (`wsgit`)

**Date:** 2026-11-28
**Status:** ACCEPTED
**Type:** Specification
**Parent:** [SPEC-GIT-GUARD](SPEC-GIT-GUARD.md)
**Decision:** [ADR-0001](../decisions/ADR-0001-git-execution-identity.md)
**Research:** [RESEARCH-GIT-EXEC-IDENTITY-2026-11](../research/RESEARCH-GIT-EXEC-IDENTITY-2026-11.md)
**Related:** [SPEC-GIT-IDENTITY](SPEC-GIT-IDENTITY.md),
[SPEC-GIT-GUARD-DEPLOYMENT](SPEC-GIT-GUARD-DEPLOYMENT.md),
[SPEC-GIT-GUARD-INSTALL](SPEC-GIT-GUARD-INSTALL.md)
**Requirements:** REQ-GGUARD-185 .. REQ-GGUARD-218

---

## 1. Problem

Real Git holds `cap_dac_override=ep`. The `.git` ownership lock is enforced by
ownership alone, so Git bypasses it. A compromised Git can rewrite
`.git/config` and `.git/hooks`, and a planted hook executes as the next caller,
including root during deployment.

Removing the capability from Git requires another way to write the root-owned
policy-bearing tree. A dedicated unprivileged identity provides it: Git writes
only what that identity owns, and owns no capability at all.

## 2. Identity

| Property | Value |
|----------|-------|
| User name | `wsgit` |
| Group name | `wsgit` |
| uid / gid | system range, allocated by provisioning |
| Login shell | `/usr/sbin/nologin` |
| Home | `/var/empty` (no writable home) |
| Capabilities | none, in any set |
| Supplementary groups | none |

Provisioning creates the account once. The guard resolves it by name at run
time and fails closed when it is absent.

### 2.1 Isolation scope (operator decision, 2026-11-28)

`wsgit` is a **single shared service identity**. The host is single-operator.
This is accepted and documented, not hidden:

- Mutable git-dir state is `wsgit`-owned, so any `wsgit` process can read any
  repository's index, objects and logs. Per-repo and per-user confidentiality
  of Git state is **not** a property of this design.
- The guard binary is world-executable and carries file capabilities, which the
  kernel grants to any executor. Any local uid can therefore reach `wsgit`.
  Execute access is restricted to the fleet group by ACL (section 3.2).
- Per-user Git identities and per-repo groups were considered and rejected for
  this iteration. They remain the upgrade path if the host becomes multi-tenant.

The controlling property is unchanged: real Git holds no capability and cannot
write root-owned policy files.

## 3. Capability delivery

Guard file capabilities (`/usr/bin/git`):

```
cap_setpcap,cap_chown,cap_dac_override,cap_fowner,cap_setuid,cap_setgid=ep
```

`sealed/git` and `git-ssh-wrapper` carry **no** file capability.

The guard keeps `cap_chown`, `cap_fowner` and `cap_dac_override` for the
ownership lock and reconcile passes, which run in the guard process, not in
Git. `cap_setpcap` is required to drop the bounding set. `cap_setuid` and
`cap_setgid` are required for the switch.

### 3.1 Child exec sequence

Order is mandatory. Dropping the bounding set requires `CAP_SETPCAP` in the
effective set, which is lost once the uid becomes non-root.

1. Clear the inheritable set.
2. Clear the ambient set.
3. Drop every capability from the bounding set (`PR_CAPBSET_DROP`, all values
   up to `CAP_LAST_CAP`).
4. `setgroups([wsgit_gid])`.
5. `setresgid(wsgit_gid, wsgit_gid, wsgit_gid)`.
6. `setresuid(wsgit_uid, wsgit_uid, wsgit_uid)`.
7. `umask(0o002)`.
8. `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
9. `execve(sealed/git, argv, envp)`.

Every step is async-signal-safe. A failure at any step writes the fixed
`CHILD_SETUP_CAP_FAIL` status byte and exits; the parent maps it to
`GuardError::MissingCap`. No diagnostic text is produced in the child.

After step 9 the process has empty permitted, effective, inheritable, ambient
and bounding sets, and uid/gid `wsgit`.

### 3.2 Guard execute access

File capabilities are granted to any executor, so a world-executable guard lets
every local uid reach `wsgit`. Provisioning restricts execute access:

```
user::rwx
user:<agent>:--x
group::--x
mask::--x
other::---
```

Read and write stay root-only. The mode word becomes `0710`. Drift from this
state is CRITICAL. Root operators are unaffected.

### 3.3 Environment reaching real Git

The child environment is an **allowlist** (`config/git_guard_environment.yaml`,
compiled by `build.rs`). `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH` and
`XDG_CONFIG_HOME` are not on it and never reach real Git. Loader injection is
therefore already neutralised; no new control is required.

`HOME` **is** on the allowlist and is caller-controlled. The guard shall override
it unconditionally for non-privileged callers (section 5.1). Stripping is not
sufficient; the override must be applied after the allowlist filter.

## 4. Ownership split

### 4.1 Policy paths (root:root)

| Path | Mode |
|------|------|
| `.git` (directory itself) | `0o1775` plus ACL, see 4.3 |
| `.git/config` | `0o644` |
| `.git/config.worktree` | `0o644` |
| `.git/hooks/` and everything under it | dirs `0o755`, hooks `0o755` |
| `.git/info/` and everything under it | dirs `0o755`, files `0o644` |
| `.git/commondir`, `.git/gitdir` | `0o644` |
| `.gitmodules` | `0o644` |
| worktree policy globs (`*_exceptions.yaml`, etc.) | `0o644` |

### 4.2 Mutable paths (`wsgit:wsgit`)

Everything else under `.git` is mutable state: `objects/`, `refs/`, `logs/`,
`lfs/`, `index`, `HEAD`, `packed-refs`, `FETCH_HEAD`, `ORIG_HEAD`,
`COMMIT_EDITMSG`, `MERGE_*`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, `rebase-merge/`,
`rebase-apply/`, `sequencer/`, `worktrees/`, `modules/`, and any transient file
Git creates.

The rule is an allowlist of policy names, not an allowlist of mutable names.
A new transient file created by Git is already `wsgit`-owned and stays that
way. Object stores are chowned at the directory level and not descended into.

Mutable files are `0o664`, mutable directories `0o775`, so the agent can read
Git state but cannot write it.

### 4.3 The `.git` directory

`.git` stays **root-owned** with the sticky bit set, mode `0o1775`, and a POSIX
access ACL:

```
user::rwx
user:wsgit:rwx
group::r-x
mask::rwx
other::r-x
```

Consequences:
- `wsgit` can create and rename its own entries.
- The sticky bit prevents `wsgit` from unlinking or renaming root-owned policy
  files.
- `wsgit` is not the owner, so it cannot `chmod` the directory and cannot
  remove the sticky bit.
- `chmod(0o1775)` preserves the ACL mask, because the group bits equal the mask.

The guard ensures this ACL on every lock pass. It reads
`system.posix_acl_access`, compares, and writes only when different.

### 4.4 Worktree

The worktree stays agent-owned. Git runs as `wsgit`, so it needs access.
Ownership is **never** changed here.

The access ACL preserves each entry's existing owner, group and other bits and
adds one named user:

```
user::<existing owner bits>
user:wsgit:rwx
group::<existing group bits>
mask::rwx
other::<existing other bits>
```

This matters: a scratch repository created `0700` must not become world-readable
because Git ran in it. The earlier fixed `group::rwx / other::r-x` form widened
every tree it touched and is withdrawn.

Default ACLs are set **only on directories Git must write** (the worktree root
and the git dir), so new entries inherit access for both principals:

```
default:user::<existing owner bits>
default:user:wsgit:rwx
default:user:<agent>:rwx
default:group::<existing group bits>
default:mask::rwx
default:other::<existing other bits>
```

Everywhere else, access ACLs are applied to existing entries only. A default ACL
is a permanent grant: every file created later in that directory inherits
`wsgit` access, including secrets the agent writes after Git exits. Limiting
default ACLs to the two directories Git writes bounds that exposure
(attack surface S8).

The explicit `mask::rwx` is required. Without it, a file created with mode
`600` collapses the mask and removes `wsgit` access (research F8).

Git sets `umask(0o002)` in the child, so files it creates keep group write. The
child's only supplementary group is `wsgit` (section 3.1 step 4), so group write
does not cross users.

The walk prunes `.git`, `.venv`, `node_modules` and `target`. Real Git never
reads or writes them, and `.git` is handled by the ownership split.

### 4.5 ACL implementation

POSIX ACLs are manipulated through the `system.posix_acl_access` and
`system.posix_acl_default` extended attributes. The binary format is a little
endian `u32` version (`2`) followed by 8-byte entries: `u16` tag, `u16`
permission, `u32` id (`0xffffffff` when not named).

Tags: `USER_OBJ=0x01`, `USER=0x02`, `GROUP_OBJ=0x04`, `GROUP=0x08`,
`MASK=0x10`, `OTHER=0x20`. Permissions: read 4, write 2, execute 1.

`setxattr` and `getxattr` are called from the single reviewed unsafe boundary
(`linux_ffi`). No new crate dependency is introduced. `CAP_FOWNER` authorizes
setting ACLs on files the guard does not own.

The syscalls shall be the **`l`-prefixed** forms (`lsetxattr`, `lgetxattr`) so a
symlink is never followed. Every caller shall additionally refuse a symlink
before writing. `chown` on a git-dir entry shall likewise never follow a
symlink: `lchown`, or skip. See 4.6.

### 4.6 Symlink and file-type safety

The guard holds `CAP_CHOWN` and `CAP_FOWNER`. Any path it processes that turns
out to be a symlink is an arbitrary-ownership / arbitrary-ACL primitive unless
the syscall is no-follow. Three concrete rules:

1. **No following, ever.** Ownership and ACL operations on git-dir and worktree
   entries use no-follow syscalls. A symlink entry is skipped, not resolved.
2. **`.git` may be a file.** In a submodule or a linked worktree, `.git` is a
   regular gitfile, not a directory. It shall be locked as a root-owned `0o644`
   policy file. The directory mode `0o1775` shall never be applied to a regular
   file. The real gitdir is resolved from the gitfile and the split applied there.
3. **Refuse before write.** A symlink at `.git` itself is refused with exit 3.
   The guard shall not write an ACL through it, even if the ownership step
   already returned early.

Attack surfaces S1, S2 and S3 are these three rules. Each requires a guest probe
that plants a symlink to a root-owned canary and asserts the canary's owner,
mode and ACL are unchanged.

### 4.7 Grant scope

Scope selects the **execution identity**, not permission to run. The guard
grants the Git identity access only where it owns a root-owned policy tree to
protect:

- **In scope**: repositories inside the recorded workspace root, and clones of
  provisioned remotes outside it (the existing H4 rule). Real Git runs as
  `wsgit`; the ownership split and the worktree ACLs apply.
- **Out of scope**: scratch clones, `/tmp` sandboxes, upstream checkouts. There
  is no root-owned policy tree, so real Git runs as the **calling uid** with an
  empty capability set and a cleared bounding set. No grant is written, no ACL
  is touched, no ownership changes.

This closes S4 without breaking ordinary workflows. `git init <path>` and
`git clone <url> <path>` take a caller-controlled target; an out-of-scope target
simply runs capless as the caller, who can only write what they already own. The
guard never becomes a confused deputy, because it never writes access to a path
it does not already protect.

Refusing out-of-scope repos outright was considered and rejected: it breaks
ad-hoc `git init`, scratch clones and the policy-matrix fixtures, while adding
no protection: there is no policy tree there to defend.

The policy lock (root ownership of policy files, worktree globs) keeps the same
scope rule.

## 5. Repository discovery and identity

`safe.directory` is protected configuration. The guard already injects
`safe.directory=*` through `GIT_CONFIG_COUNT`, which is command scope and is
honored. That mechanism is unchanged and works under `wsgit`.

Commit identity:
- For an agent caller, identity is resolved as today from the root-owned
  per-user configuration and injected as `user.name` / `user.email`.
- For a `wsgit` caller (a nested guard invocation from a hook), the incoming
  `GIT_AUTHOR_*` and `GIT_COMMITTER_*` values are preserved. They originate
  from the guard-injected parent environment.

The nested gate is the uid **plus** the guard session marker injected by the
parent. The uid alone is sound only because nothing else can become `wsgit`;
the marker makes the bypass fail closed if that ever changes (attack surface
S10). A `wsgit` caller without the marker is treated as an ordinary caller.

### 5.1 HOME override

`HOME` is on the environment allowlist and is caller-controlled. Real Git runs
as `wsgit`, so an agent-supplied `HOME` both leaks a cross-uid read attempt and
lets the caller choose which global state Git consults.

The guard shall inject `HOME=<wsgit state dir>` (section 6) **after** the
allowlist filter, unconditionally, for every non-privileged caller. A caller-set
`HOME` shall not survive. Privileged root operators keep their own `HOME`.

Consequence, accepted: the agent's global git config no longer applies. Aliases,
`insteadOf`, credential helpers, global excludes and global `core.hooksPath` are
not inherited. Only the guard-injected identity, `safe.directory` and SSH
settings survive. Global `core.hooksPath` being ignored is a security gain: an
agent-controlled global hook path can no longer influence Git.

## 6. SSH transport

`git-ssh-wrapper` carries no file capability.

### 6.1 Credential channel (operator decision, 2026-11-28)

**Agent socket only.** Provisioning shall **not** grant `wsgit` read access to
private keys. The earlier `user:wsgit:r--` key ACL is withdrawn: it made every
provisioned private key readable by any `wsgit` process, which is key
exfiltration, not authentication (attack surface S6).

Instead:
1. The guard forwards `SSH_AUTH_SOCK` only for `fetch`, `push` and `ls-remote`,
   and strips it for local subcommands. The wrapper does **not** use the
   forwarded value: it resolves the provisioned socket for the origin user
   itself (step 3). The caller's own socket lives in a `0700` per-user runtime
   directory that `wsgit` cannot traverse, so it is never a usable source.
2. The key must already be loaded into an agent `wsgit` can reach. The wrapper
   shall **stop spawning its own agent and stop reading key files**: an uncapped
   `wsgit` wrapper cannot read a root-owned `0600` key, which is exactly what the
   withdrawn capability used to allow. See the amendment in
   [SPEC-GIT-IDENTITY](SPEC-GIT-IDENTITY.md).
3. Provisioning loads each fleet user's key into a **persistent per-user
   ssh-agent that runs as `wsgit`**. OpenSSH `ssh-agent` checks the connecting
   peer with `getpeereid` and admits only its own uid or root. A root-owned
   agent therefore refuses `wsgit` outright, and an ACL connect grant cannot
   override that application-level check. The agent must own the uid that
   connects to it. Root still creates the socket directory, sets the ACL and
   loads the key, because root is exempt from the peer check. The private key
   file stays `0600 root:root` with no `wsgit` ACL.
4. The wrapper passes `-o IdentityAgent=<provisioned sock>`. `IdentityFile`
   names the key pair, not the public half: ssh reads the adjacent
   world-readable `.pub` and takes the private operation from the agent. Naming
   the `.pub` makes ssh parse it as a private key and fail in libcrypto.
5. The wrapper rejects a caller-supplied `--origin-user` unless its own euid is
   `wsgit` **and** the guard session marker is present. The argv allowlist shall
   reject `--origin-user` arriving through a crafted URL (attack surface S18).
6. The confined child receives `GIT_SSH`, never `GIT_SSH_COMMAND`. Git passes
   `GIT_SSH_COMMAND` through a shell, and in the confined child that shell is
   the capability-bearing guarded bash, which the empty bounding set refuses
   with execve EPERM. `GIT_SSH` is exec'd directly. It carries no argv, so the
   origin user travels in the guard-owned `WORKSPACE_GUARD_ORIGIN_USER`,
   injected after the caller's copy is dropped.
7. `/usr/bin/ssh` is contained by the binary guard under a policy that
   constrains **only** the Git identity: root is allowed, `wsgit` is allowed
   only when the session marker is present and its parent executable is the
   installed `git-ssh-wrapper`, and every other uid is allowed. Other uids
   cannot connect to the agent socket at all (step 3), so they hold no signing
   oracle and need no restriction. Without this, any `wsgit` process could run
   `ssh -o IdentityAgent=<sock>` directly and bypass the wrapper's argv and
   host allowlist (attack surface S19).

**Status 2026-12-01: steps 1 to 6 implemented; step 7 in progress.** The
original step 3 text specified a root-owned agent. That is unimplementable with
stock OpenSSH and was the reason no agent fetch or push ever succeeded. The
correction is recorded in
[AUDIT-HARDENING-2026-11](../AUDIT-HARDENING-2026-11.md).

**Residual (S20).** Key material now resides in a `wsgit`-owned process address
space rather than a root-owned one. Confidentiality of those bytes therefore
rests on Yama rather than on uid separation. At the `ptrace_scope=2` required by
REQ-EXEC-121, `wsgit` holds no `CAP_SYS_PTRACE` and cannot read any process
memory, so the two arrangements are equivalent. At the live `ptrace_scope=1`,
ptrace is permitted only for a caller's own descendants; a systemd-spawned agent
is not a descendant of an arbitrary `wsgit` process, and `/proc/pid/mem` and
`process_vm_readv` use the same `PTRACE_MODE_ATTACH` check. Core dumps pipe to
root-owned apport. The residual is a `wsgit` process that is an ancestor of the
agent, which the systemd unit does not create.

The rejected alternative remains a per-invocation key loan by the guard, which
still holds `CAP_DAC_OVERRIDE`: copy the key into `wsgit`-owned tmpfs for the
call, shred it after. That reintroduces a window in which key material is
`wsgit`-readable on disk, so it is not the selected model.

### 6.2 Host-key trust store (operator decision, 2026-11-28)

**Persistent.** `UserKnownHostsFile` lives in a `wsgit`-owned `0o700` directory
under `/var/lib/workspace-guard-wsgit`, not in `/run`.

`/run` is tmpfs. `systemd-tmpfiles` recreates the directory at boot but not its
contents, so a `/run` trust store resets on every reboot and the first fetch
re-accepts any host key. That is a MITM window which the previous model did not
have (attack surface S14).

Split of state:
| Path | Owner/mode | Lifetime | Contents |
|------|-----------|----------|----------|
| `/var/lib/workspace-guard-wsgit` | `wsgit:wsgit` `0o700` | persistent | `known_hosts`, host-key trust |
| `/run/workspace-guard-wsgit` | `wsgit:wsgit` `0o700` | per-boot | ephemeral runtime state only |

The agent can reach neither. This removes the residual recorded in
`SPEC-GIT-IDENTITY`.

The argv allowlist and host allowlist of REQ-GGUARD-160..163 are unchanged.

## 7. Hooks

Hooks are root-owned `0o755` and execute as `wsgit`. They cannot be replaced by
Git. A hook that invokes `git` reaches the guard through the exec-path symlink;
the guard sees euid `wsgit` and applies section 5.

## 8. Migration

Provisioning performs, per repository inside the recorded workspace root:

1. Ensure the `wsgit` account exists.
2. Set the guard file capabilities; remove the capability from `sealed/git`
   and `git-ssh-wrapper`. Restrict guard execute access per 3.2.
3. Create the persistent state dir and the per-boot runtime dir (6.2).
4. Grant `wsgit` connect access to the agent socket. **No private-key ACLs.**
5. Apply the worktree access ACLs recursively, preserving each entry's own
   permission bits, with an explicit mask. Default ACLs only on the worktree
   root and the git dir (4.4).
6. Re-own `.git`: policy paths to root, mutable paths to `wsgit`, `.git` itself
   root-owned sticky with the ACL. A `.git` **file** is locked `0o644` root-owned
   and its real gitdir resolved (4.6).
7. Record the delivery mode so rollback is possible.

Migration is idempotent. Every step is a no-op when the invariant already
holds. Migration never descends into `.venv`, `node_modules` or `target`, and
never touches a root-deployed artifact such as `/opt/workspace-ci`.

`WORKSPACE_ROOT` shall be resolved **physically** (`cd -P`). A symlinked checkout
path otherwise resolves the workspace root to `/` and the migration walks the
whole filesystem.

## 9. Drift and reconcile

The post-exec reconcile verifies the section 4 invariant and reports drift as
fatal (exit 74), as today. Additional checks:

- `sealed/git` has no file capability, is `root:root`, and is `0700` or `0710`
  with a `wsgit` execute-only ACL.
- `git-ssh-wrapper` has no file capability.
- The guard has all six required capabilities and the 3.2 execute ACL.
- `.git` is root-owned, sticky, and carries the `wsgit` ACL entry.
- The worktree root carries the `wsgit` access and default ACL entries.
- No private key is readable by `wsgit`.
- The persistent trust store exists and is `wsgit`-owned `0o700`.

### 9.1 Pre-exec grant failures are fatal

A failed ownership or ACL write **before** exec shall abort the invocation with
exit 3. It shall not be logged and ignored. Running real Git after a partial
grant produces a mid-operation `EPERM` and leaves the tree half-migrated
(attack surface S13).

Post-exec reconcile drift keeps the existing contract: exit 74 with the Git
result standing.

## 10. Failure handling

Every failure is surfaced. There is no reduced-assurance mode.

| Failure | Behavior |
|---------|----------|
| `wsgit` account missing | exit 3, `MissingCapabilities`, remediation hint |
| any child setup step fails | `CHILD_SETUP_CAP_FAIL`, parent exits 3 |
| pre-exec ownership/ACL write fails | exit 3, Git does not run (9.1) |
| post-exec reconcile drift | exit 74, Git result stands |
| grant target out of scope | real Git runs as the calling uid, capless; no grant written (4.7) |
| `.git` is a symlink | exit 3, refusal (4.6) |
| `safe.directory` check fails | Git's own fatal error is surfaced |
| worktree ACL mask collapsed | Git write fails visibly; operator repair path |
| agent socket unreachable | fetch/push fails visibly; no key substitute |

## 11. Operator repair path

A file created with a restrictive mode collapses the ACL mask. Repair:

```
sudo setfacl -R -m u:wsgit:rwX,m::rwX <repo>
sudo setfacl -d -m u:wsgit:rwX,m::rwX <repo>
```

The default ACL is applied to the repository root only, not recursively, per
4.4. This is exposed as an operator make target, never as an agent capability.

## 12. Rollback

Restore the file capability on `sealed/git`, restore root ownership of mutable
Git state, remove the `wsgit` ACL entries, restore the guard execute mode, and
restore the previous delivery mode. The `wsgit` account and its state directories
may remain.

## 13. Attack surface register

Surfaces introduced or left by this design, with the neutralising control.
`S`-numbers are referenced from the sections above. Evidence is the code review
of 2026-11-28; each control requires a guest probe before adoption.

### 13.1 Escalation: must be closed before ship

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S1 | `chown` follows a symlink in a git-dir entry → arbitrary target owned by `wsgit` | no-follow `lchown`, or skip symlinks | 4.6 |
| S2 | `setxattr` follows a `.git` symlink → arbitrary ACL grant | `lsetxattr`/`lgetxattr` + refuse before write | 4.5, 4.6 |
| S3 | `.git` gitfile gets directory mode `0o1775` | branch on file type; lock gitfile `0o644`; resolve real gitdir | 4.6 |
| S4 | Grant applied before the scope check → caller-chosen path ACL'd | scope selects the identity: out of scope runs capless as the caller, no grant | 4.7 |

### 13.2 Confinement and cross-user

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S5 | Shared uid → any `wsgit` process reads any repo's Git state | accepted, single-operator; documented | 2.1 |
| S6 | Private keys readable by `wsgit` via ACL | withdraw key ACLs; agent socket only; key file stays `0600 root:root` | 6.1 |
| S7 | `SSH_AUTH_SOCK` forwarded → persistent lateral movement | forward only for fetch/push/ls-remote; strip otherwise; the wrapper resolves the provisioned socket, not the caller's | 6.1 |
| S8 | Default ACL inheritance exposes files created later | default ACLs only on worktree root and git dir | 4.4 |
| S9 | Any local uid can exec the world-executable file-cap guard | execute ACL restricted to fleet, `other::---` | 3.2 |
| S10 | Nested bypass rests on a single uid check | uid **and** guard session marker; fail closed | 5 |
| S19 | A `wsgit` process runs `ssh -o IdentityAgent=<sock>` directly, bypassing the wrapper argv and host allowlist | contain `/usr/bin/ssh`; `wsgit` allowed only with the session marker and the installed wrapper as parent executable | 6.1 step 7 |
| S20 | Key material resides in a `wsgit`-owned agent address space | Yama `ptrace_scope=2` per REQ-EXEC-121; agent is systemd-spawned, never a `wsgit` descendant; cores pipe to root-owned apport | 6.1 residual |

### 13.3 Policy gaps reachable as `wsgit`

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S11 | Missing dangerous config keys: `pager.*`, `uploadpack.packObjectsHook`, `core.worktree`, `core.attributesFile`, `init.templateDir`, `core.bare`, `remote.*.url`, `core.sharedRepository`, `interactive.diffFilter`, `help.htmlPath` | add all ten patterns to the root-owned key policy via the operator yaml editor | 14 |
| S12 | `git init --template` copies attacker hooks into a new repo | block `--template`/`--template=` for init/clone; add `init.templateDir` | 14 |
| S13 | Pre-exec drift only logged, Git runs anyway | abort exit 3 | 9.1 |

### 13.4 Regressions and unverified items

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S14 | tmpfs `known_hosts` → post-reboot TOFU | persistent `/var/lib` trust store | 6.2 |
| S15 | Caller-controlled `HOME` reaches Git | unconditional override after the allowlist filter | 5.1 |
| S16 | `git maintenance` exec `EPERM`, unexplained | diagnose in a guest probe before ship; no guessing | 13.5 |
| S17 | `DISPLAY`, `WAYLAND_DISPLAY`, `SHELL`, `PWD` allowed through | probe access; strip display vars for non-interactive subcommands | 3.3 |
| S18 | Wrapper `--origin-user` injectable via a crafted URL | argv allowlist probe; require marker as well as euid | 6.1 |

### 13.5 Already neutralised: no new control

- **Loader injection.** The child environment is an allowlist. `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `PATH`, `XDG_CONFIG_HOME` never reach real Git (3.3).
- **Command-line config injection.** `core.pager`, `core.sshCommand`,
  `core.hooksPath`, `alias.*`, `include.path`, `credential.helper`,
  `protocol.*.allow` and the rest of the dangerous list are already blocked.
  S11 is the residual gap, not the whole channel.
- **Capability inheritance.** The child clears inheritable and ambient sets and
  drops the bounding set before the uid switch (3.1).

### 13.6 Open item

S16 is unresolved. `fatal: cannot exec 'maintenance': Operation not permitted`
was observed in the QEMU guest. It is either a control misfiring or a real
confinement break. It shall be diagnosed with a guest probe, not assumed.

**New evidence 2026-12-01.** The same class of failure now reproduces on the
host, during a successful agent commit through the hook broker:

```
fatal: cannot exec 'maintenance': Permission denied
```

The errno differs: EACCES on the host, EPERM in the guest. The commit itself
succeeded, so Git treats the maintenance fork as non-fatal. `git maintenance`
is a builtin dispatched through the exec-path frontend, which is the guard
symlink, so the confined child is attempting to exec a capability-bearing
binary with an empty bounding set. That is the same mechanism as the
`GIT_SSH_COMMAND` defect (6.1 step 6), not a separate confinement break. It
shall be confirmed by probe before the row is closed, and the errno difference
between host and guest explained rather than assumed.

## 14. Policy additions required

The dangerous-key policy and the argv scanner are root-owned. Changes go through
the operator yaml editor (`sudo make yaml-add`), never a hand edit:

- `config/git_guard_config_keys.yaml`: the ten S11 patterns.
- argv scanner: `--template` / `--template=` blocked for `init` and `clone`.

## 15. Acceptance gates

G1 through G7 from the research document must pass in a disposable QEMU guest.
G8 records the Landlock ABI as information only. Gates G9 through G16 cover the
attack surface register:

| Gate | Asserts | Status |
|------|---------|--------|
| G9 | symlink canary in `.git`: owner, mode and ACL unchanged (S1, S2) | PASS |
| G10 | `.git` gitfile is `0o644` root-owned; real gitdir split applied (S3) | PASS |
| G11 | out-of-scope `git init <path>` runs capless as the caller; no ACL written, no ownership change (S4) | PASS |
| G12 | no private key readable by `wsgit`; fetch/push work via the agent socket (S6, S7) | **FAIL, re-opened 2026-12-01.** The key is unreadable, but no agent fetch or push ever succeeded. The earlier PASS rested on a probe that stopped at DNS failure and never reached the agent peer check. See 15.3 |
| G13 | guard execute ACL denies a non-fleet uid (S9) | PASS |
| G14 | nested guard as `wsgit` without the marker is treated as ordinary (S10) | PARTIAL: unit test covers the negative branch only; see 15.2 |
| G15 | caller-set `HOME` does not survive; trust store persists across a simulated restart (S14, S15) | PASS: HOME override proven; store is `0700 wsgit:wsgit` on ext2/ext3 under `/var/lib`, wsgit-writable. A full restart cycle is not simulated |
| G16 | the ten S11 keys and `init --template` are blocked (S11, S12) | PASS: all ten keys refused by name; `--template` blocked in both spellings |

Evidence: `make test-vm-guard`, disposable QEMU guest, 12 vCPU / 12g, exit 0,
`1 passed in 200.39s`, "Tier 3 complete" and "QEMU guest E2E complete". Probe
script `scripts/podman/e2e-wsgit-surfaces.sh`. Cargo gates green in both
feature modes.

G16 was operator-blocked until 2026-11-28, when the operator applied
`/tmp/opencode/hardening-audit/operator-yaml-edits.sh`: the ten S11 patterns
were added to the root-owned immutable `config/git_guard_config_keys.yaml`
through the secure yaml editor, and the `acl` package was declared in
root-owned `config/system-deps.yaml` (`platforms: [linux]`). Both files
validate and retain `root:root 0644`; the key policy keeps its immutable
attribute. The guest probe now passes.

### 15.1 Defects found while building the gates

Each was a real defect, not a probe artifact. All are fixed and covered by the
passing run above.

1. `extract_worktree_verb` returned the operand of a leading global flag, so
   `git -C <path> worktree add <target>` was classified as an unknown verb and
   blocked. The verb is now the first non-flag token after `worktree`.
2. `guard_write_workspace_root` wrote only the state-dir override, never the
   canonical `/usr/lib/workspace-guard/workspace-root` the binary reads.
   `is_workspace_path()` was therefore false everywhere and **the ownership
   split never applied**. It now writes both, mirroring
   `guard_write_deployment_class`; uninstall removes both.
3. A `.git` gitfile was never owned. `rev-parse --absolute-git-dir` resolves a
   gitfile to its target directory, so the gitfile branch of `gitown::apply`
   was unreachable. `resolve_worktree` plus `lock_at` now pass the caller's
   worktree, and the gitfile is owned as a `0o644` root policy file.

`git worktree add` still cannot complete: it forks `reset --hard`, which the
guard blocks for every user by design. That control was not weakened. G10
constructs the gitfile directly instead.

### 15.2 Why G14 is only partially proven

`is_wsgit_caller()` requires both `euid == wsgit` and the session marker. The
unit test `is_wsgit_caller_requires_uid_and_session_marker` asserts the negative
branch: without the marker the uid alone is never sufficient. It does not prove
the positive branch, because setting the marker in a test needs `env::set_var`,
which is banned in tests.

A guest probe is also impossible. `wsgit` is not a fleet login uid, so the guard
execute ACL denies it, which is exactly what G13 proves. The nested path only
arises when the guard itself drops to `wsgit` and real Git forks a guarded child
through the exec-path frontend, with the marker set by the parent. There is no
external way to enter that path as `wsgit` without the marker.

The positive branch is therefore exercised only by the passing functional Git
run, not by a dedicated assertion. This is recorded as a gap, not as a pass.

### 15.3 G12 re-opened: what the original probe did not reach

`config/git_ssh_allowlist.yaml` permits exactly one destination: `git@github.com`.
`validate_ssh_args` refuses any other user or host before ssh runs. The QEMU
guest is `network: none`, so github.com is unreachable.

A local probe (`ssh://agent@127.0.0.1/<bare repo>`) is therefore refused by
design. Adding `127.0.0.1` and `agent` to the allowlist would weaken a
production credential control to satisfy a test, and the allowlist is compiled
into the binary, so a "guest-only" entry would need a build feature that must
never leak into a production build. Neither is done. That reasoning stands.

The original probe targeted the allowed destination and asserted that ssh was
invoked and failed on DNS. **That assertion was too weak, and the PASS it
produced was wrong.** Four defects sat between the wrapper and a working
transport, and the probe stopped before any of them:

1. The confined child received `GIT_SSH_COMMAND`, which Git passes through a
   shell. The guarded bash carries capabilities, so execve returned EPERM. ssh
   was never invoked at all in the confined path.
2. The wrapper forwarded the caller's `SSH_AUTH_SOCK`, which lives under a
   `0700` per-user runtime directory `wsgit` cannot traverse. Even `stat` failed
   with EACCES.
3. `IdentityFile` named the `.pub` half, which ssh parses as a private key and
   rejects in libcrypto, so no key was offered.
4. With those three corrected, the provisioned agent refused the connection:
   `uid mismatch: peer euid 997 != uid 0`. A root-owned agent admits only root.

The DNS-failure assertion could not distinguish "ssh ran and the network is
absent" from "ssh never ran". The guest has no network, so every failure looked
like a network result.

Corrected acceptance for G12, all required:

- the guard sets `GIT_SSH` and no `GIT_SSH_COMMAND` for the confined child;
- the wrapper resolves `/run/workspace-guard-agents/<user>/agent.sock` and never
  reads the caller's socket;
- `build_ssh_argv` pins `IdentityAgent`, `IdentityFile` as the key pair,
  `IdentitiesOnly=yes` and the persistent `UserKnownHostsFile`;
- the agent runs as `wsgit` and accepts a `wsgit` peer;
- `wsgit` cannot read the private key file;
- a real `git push` from the agent succeeds end to end on a networked host;
- `/usr/bin/ssh` is contained, and a `wsgit` invocation whose parent is not the
  installed wrapper is refused (S19).

Evidence to date: the first agent commit through the hook broker succeeded
(`3b66fdb`), and the push reached the agent peer check and was refused there.
Items 1 to 3 are fixed and covered by regressions. Items 4 to 7 are the work in
progress. No allowlist entry was added or weakened.

The host is unchanged until the operator reviews the evidence.
