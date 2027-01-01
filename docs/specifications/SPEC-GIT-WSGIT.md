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
This is accepted and documented openly:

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
cap_setpcap,cap_chown,cap_dac_override,cap_fowner,cap_setuid,cap_setgid,cap_sys_admin=ep
```

`sealed/git` and `git-ssh-wrapper` carry **no** file capability.

The guard keeps `cap_chown`, `cap_fowner` and `cap_dac_override` for the
ownership lock and reconcile passes, which run in the guard process rather than
in Git. `cap_setpcap` is required to drop the bounding set. `cap_setuid` and
`cap_setgid` are required for the switch. `cap_sys_admin` is required only to
unshare the private mount namespace that gives the confined child an execable
`/bin/sh` (section 7.6); it is never loaned onward.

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
| `.git` (directory itself) | `0o775` plus ACL, see 4.3 |
| `.git/config` | `0o644`, sealed immutable |
| `.git/config.worktree` | `0o644`, sealed immutable |
| `.git/hooks/` and everything under it | dirs `0o755`, hooks `0o755`; the directory and each hook sealed immutable |
| `.git/info/` and everything under it | dirs `0o755`, files `0o644`; the directory sealed immutable |
| `.git/commondir`, `.git/gitdir` | `0o644`, sealed immutable |
| `.gitmodules` | `0o644` |
| worktree policy globs (`*_exceptions.yaml`, etc.) | `0o644` |

### 4.2 Mutable paths (root:root plus a `wsgit` ACL grant)

Everything else under `.git` is mutable state: `objects/`, `refs/`, `logs/`,
`lfs/`, `index`, `HEAD`, `packed-refs`, `FETCH_HEAD`, `ORIG_HEAD`,
`COMMIT_EDITMSG`, `MERGE_*`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, `rebase-merge/`,
`rebase-apply/`, `sequencer/`, `worktrees/`, `modules/`, and any transient file
Git creates.

The rule is an allowlist of policy names. Mutable names are excluded from it.
A new transient file created by Git is mutable by default. The ownership walk
descends into every mutable subtree, including object-store fan-out directories:
a pre-existing fan-out dir keeps its old owner otherwise, and `0o775` gives
"other" no write, so the confined identity could not write a single pre-existing
object.

Mutable files are `0o664`, mutable directories `0o775`, so the agent can read
Git state but cannot write it. `wsgit` reaches them through a named ACL entry
rather than through ownership:

```
# mutable file
user::rw-
user:wsgit:rw-
group::rw-
mask::rw-
other::r--

# mutable directory
user::rwx
user:wsgit:rwx
group::rwx
mask::rwx
other::r-x
```

A mutable file never grants `wsgit` execute: Git state is data rather than a program.

The split is therefore a **lock-state** split rather than an owner split. Root owns
everything under the git dir; policy paths carry the immutable flag and mutable
paths do not. See 4.8 for the kernel rule that forces this.

### 4.3 The `.git` directory

`.git` stays **root-owned**, mode `0o775`, with a POSIX access ACL:

```
user::rwx
user:wsgit:rwx
group::r-x
mask::rwx
other::r-x
```

Consequences:
- `wsgit` can create, rename and remove entries, including the root-owned
  mutable state Git renames on every commit.
- There is **no sticky bit**. `check_sticky` exempts only caller-owns-directory,
  caller-owns-victim and `CAP_FOWNER`; it has no directory-owner-equals-victim-owner
  exemption, so a sticky `.git` refused `wsgit`'s rename of the root-owned index
  and every confined commit failed. See 4.8.
- Root-owned policy paths are sealed immutable by the installer instead. The
  seal blocks unlink and rename per inode, so it protects `config`, `hooks` and
  `info` without restricting the mutable state beside them.
- `wsgit` is not the owner, so it cannot `chmod` the directory.
- `chmod(0o775)` preserves the ACL mask, because the group bits equal the mask.

The guard ensures this ACL on every lock pass. It reads
`system.posix_acl_access`, compares, and writes only when different. It reads
the immutable flag on policy paths and reports an unsealed one as drift; it
never sets the flag, because `CAP_LINUX_IMMUTABLE` would also let it clear the
audit sink's append-only flag (REQ-GGUARD-222/234).

### 4.4 Worktree

The worktree stays agent-owned. Git runs as `wsgit`, so it needs access.
Ownership is **never** changed here.

The access ACL preserves each entry's existing owner, group and other bits and
names both principals:

```
user::<existing owner bits>
user:wsgit:rwx
user:<agent>:rwx
group::<existing group bits>
mask::<existing group bits>
other::<existing other bits>
```

The agent is named because a cloned worktree is created by the agent's own
`git clone`; without that grant the agent cannot edit the checkout it just made.
The mask is never widened beyond the entry's existing group bits.

This matters: a scratch repository created `0700` must not become world-readable
because Git ran in it. The earlier fixed `group::rwx / other::r-x` form widened
every tree it touched and is withdrawn.

#### 4.4.1 Policy entries carry no named grant

An entry that is locked policy is stripped of every named user instead:

```
user::<existing owner bits>
group::<existing group bits>
mask::<existing group bits>
other::<existing other bits>
```

Policy is identified from the compiled lists in `config/shared_locked_paths.yaml`
(`LOCKED_RECURSIVE_TREE_PATHS`, `LOCKED_INDIVIDUAL_FILE_PATHS`,
`LOCKED_GLOB_PATTERNS`), from root ownership of a directory, and from the
policy-directory rule in 4.4.2. The guard parses no YAML at runtime
(REQ-GGUARD-172 dependency ceiling).

#### 4.4.2 Policy directories: the parent is the control

A root-owned policy file is **not** protected while its parent directory is
agent-writable. POSIX unlink permission comes from the directory rather than
the file: the agent can remove a root-owned `0644` policy file and recreate it
agent-owned, without a write ever touching the original inode. A file-level
write check cannot observe this (attack surface S21).

`<repo>/config/` is therefore a policy directory, declared once in
`config/shared_locked_paths.yaml` as `policy_dir_paths` and compiled to
`POLICY_DIR_PATHS`. The rule is structural and non-recursive:

- the directory itself is root-owned `0755` and carries no named grant;
- its **direct** children whose name ends in the policy child suffix (`.yaml`)
  are root-owned `0644` policy files and carry no named grant;
- every other child keeps its own owner and its own grants.

The third bullet is essential. `config/` legitimately holds non-policy
entries: `*.example` templates, `*.toml` account files, `*.bak.*` copies, and
subdirectories such as `himalaya/`, `aide/`, `auditd/`, `sandbox/`, `systemd/`.
Those stay agent-editable. Propagating the directory's policy state to every
child would strip their grants and is forbidden.

The rule applies only at the repository root. A nested `src/config/` is ordinary
worktree and is never locked.

One declaration enforces the rule in three places: the ownership lock
(`gitdir::lock_at`), the worktree ACL walk (`gitacl::own_worktree_acls`), and
post-exec reconcile (SPEC-GIT-GUARD 8.3). The lock runs on the pre-exec path, so
a fresh clone is covered without waiting for a mutating porcelain.

**Runtime and application configuration shall not live in `config/`.** A file
the agent must create or replace at runtime cannot satisfy this rule, because
the directory no longer permits create or unlink. Such configuration belongs in
a separate directory outside the policy tree.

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

The walk prunes `.git`, `.venv`, `node_modules`, `target`, `.boot-linux` and
`.boot-macos`. Real Git never reads or writes them, and `.git` is handled by the
ownership split. Symlinks are never granted: the write would follow them.
Immutable and append-only entries are skipped, because a write grant would strip
the control protecting guard policy.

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
   entries use no-follow syscalls. A symlink entry is skipped and never resolved.
2. **`.git` may be a file.** In a submodule or a linked worktree, `.git` is a
   regular gitfile rather than a directory. It shall be locked as a root-owned `0o644`
   policy file. The directory mode `0o775` shall never be applied to a regular
   file. The real gitdir is resolved from the gitfile and the split applied there.
3. **Refuse before write.** A symlink at `.git` itself is refused with exit 3.
   The guard shall not write an ACL through it, even if the ownership step
   already returned early.

Attack surfaces S1, S2 and S3 are these three rules. Each requires a guest probe
that plants a symlink to a root-owned canary and asserts the canary's owner,
mode and ACL are unchanged.

### 4.7 Grant scope

Scope selects the **execution identity**. Permission to run is decided
separately. The guard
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

### 4.8 The two sticky-directory rules, and why `.git` carries neither

`.git` was sticky **and** group-writable, because the group permission bits
are the ACL mask and 4.3 requires `mask::rwx`. Those two properties together
activate a kernel hardening rule.

With `fs.protected_regular=2`, `may_create_in_sticky` returns `EACCES` for
`O_CREAT` on an existing file when all of these hold:

- the directory has the sticky bit;
- the file owner differs from the directory owner;
- the caller's fsuid differs from the file owner;
- the directory is world-writable, **or** group-writable and
  `fs.protected_regular >= 2`.

Mode bits and capabilities do not affect the check. `CAP_DAC_OVERRIDE` does not
bypass it.

Observed failure (2026-12-02): a root `git commit` passed every pre-commit gate
and then died at the final message write.

```
fatal: could not open '.git/COMMIT_EDITMSG': Permission denied
```

`strace` evidence:

```
openat(AT_FDCWD, ".git/COMMIT_EDITMSG", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 EACCES
openat(AT_FDCWD, ".git/index.lock", O_WRONLY|O_CREAT|O_EXCL, 0666)     = 3
```

The same process, root with full capabilities and AppArmor-unconfined, created a
new file successfully and was refused an existing one. `touch` on the same path
succeeded because `utimensat` carries no `O_CREAT`. Widening the file to `0666`
did not help, because the check is ownership-based.

`COMMIT_EDITMSG` was `wsgit:wsgit` inside a `root:root` directory, so root was
neither the file owner nor the directory owner. Agent commits worked because real
Git runs as `wsgit`, which owns the file. `index.lock` worked because a newly
created file is owned by its creator.

Resolution (2026-12-02): mutable state is root-owned with a named `wsgit` ACL
grant (4.2). `inode->i_uid == dir->i_uid` exempts the `O_CREAT` check for
**every** caller, and `wsgit` keeps write access through the ACL.
REQ-GGUARD-224 records the requirement.

#### The second rule: `check_sticky` refuses the confined rename

Root-owned mutable state in a sticky directory fixes `O_CREAT` and breaks
`rename`. Git writes the index by creating `index.lock` and renaming it over
`index`. `check_sticky` returns `EPERM` unless one of these holds:

- the caller's fsuid equals the **directory** owner;
- the caller's fsuid equals the **victim** owner;
- the caller holds `CAP_FOWNER` with respect to the directory.

There is **no** `inode->i_uid == dir->i_uid` exemption, unlike
`may_create_in_sticky`. `wsgit` owns neither the root-owned directory nor the
root-owned index and holds no capability, so every confined commit failed:

```
fatal: unable to write new index file
```

Measured live (2026-12-03, regression 26): a foreign uid with an ACL grant on a
`1775 root:root` directory renames a root-owned entry with `Operation not
permitted`; the same rename succeeds once the directory is `0775`.

The two rules cannot both be satisfied while `.git` is sticky. Root-owned
mutable state is required by the first; the second then refuses the confined
rename of it. Making the victims `wsgit`-owned reintroduces the first failure
for root, making `.git` `wsgit`-owned breaks root's rename (root's Git child is
loaned only `cap_dac_override`), and loaning `cap_fowner` would defeat the
policy protection the sticky bit provided.

Resolution (2026-12-03, REQ-GGUARD-234): `.git` carries no sticky bit. Policy
paths are sealed immutable by the installer, which blocks unlink and rename per
inode. The guard reads the flag and reports an unsealed policy path as drift; it
never sets it, because `CAP_LINUX_IMMUTABLE` would also let it clear the audit
sink's append-only flag (REQ-GGUARD-222). Hook installation lifts the hooks
directory seal for its write and restores it on every exit path.

Rejected alternatives, each weakening an existing control:

| Alternative | Why rejected |
|-------------|--------------|
| Lower `fs.protected_regular` | Weakens system-wide hardening for every sticky directory. |
| Keep sticky and seal nothing | Lets `wsgit` rename `.git/hooks`, disabling every hook. |
| Give the guard `CAP_LINUX_IMMUTABLE` | It could clear the audit sink's `+a` and truncate the evidence. |
| Loan `cap_fowner` to the Git child | Defeats sticky protection for policy paths too. |
| Drop the group-write bit | Impossible while the ACL mask is `rwx`; the group bits *are* the mask. |
| Drop root's Git to `wsgit` for mutable-only subcommands | Removes the root-run maintenance path that writes root-owned policy files directly. |

`gitown::check` verifies owner, mode **and** the named grant. Root ownership
without the grant locks the Git identity out, so an owner-only check would report
healthy while `wsgit` could not write.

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
exfiltration rather than authentication (attack surface S6).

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
   names the key pair rather than the public half: ssh reads the adjacent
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
`wsgit`-readable on disk, so that model is rejected.

### 6.2 Host-key trust store (operator decision, 2026-11-28)

**Persistent.** `UserKnownHostsFile` lives in a `wsgit`-owned `0o700` directory
under `/var/lib/workspace-guard-wsgit`. `/run` is excluded.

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

## 7. Hooks and the exec-path frontend

Hooks are root-owned `0o755` and execute as `wsgit`. They cannot be replaced by
Git.

### 7.1 Hooks (implemented)

A hook cannot exec the guarded shell: the confined identity has an empty
bounding set and the shell carries file capabilities, so the kernel refuses
execve with EPERM (capabilities(7), capability-dumb safety check). Each hook
therefore execs the capless client installed as
`/usr/lib/workspace-guard/hookbin/bash`, which forwards the invocation over two
pipes the guard parent inherited into Git. The parent executes the verified
root-owned hook as the original caller through the guarded shell, where it is
scanned and audited. Git keeps its own dispatch order, arguments, message file,
stdin and abort semantics. Protocol: `src/hook_client/main.rs` and
`git-guard/src/hookbroker/mod.rs`.

Only the exit code travels back, over `WSGH2`. The hook inherits the parent's
stdout and stderr, so its report reaches the caller in the order written and on
the stream written to. This matches §7.2, where the exec frontend passes the
client's real descriptors 0, 1 and 2: Git does not capture hook output, and real
Git is exec'd with inherited stdio, so an unbrokered hook writes straight to the
caller's terminal.

`WSGH1` captured both streams and returned them as `OUTLEN`/`ERRLEN` blobs, which
the client replayed as all stdout then all stderr. That reordered every failing
report, because a CI gate writes its header to stderr (`ci_fail`) and its
violation list to stdout. The header landed in a different block from its
details, and the block was pushed out of the visible window by the warning flood
described below. Capture is correct only where the caller consumes the bytes;
for a hook there is no such consumer.

The broker also injects the guard's canonical `WORKSPACE_GUARD_SESSION=1` into
the hook, exactly as `exec_env::build_envp` does for the Git child. The client
forwards only Git's own `GIT_*` names and the broker clears the environment, so
a marker inherited from Git does not survive into the hook. Without the
injection `is_nested_session()` was false on every nested `git` call inside a
brokered hook, and each one re-reported the guard's own canonical identity to
stderr and `/dev/tty`. The value is never taken from the request, so a caller
cannot smuggle it. It grants no bypass: `is_wsgit_caller()` also requires the
wsgit uid, and the broker runs the hook as the original caller.

The earlier text of this section said a hook reaches the guard through the
exec-path symlink and the guard sees euid `wsgit`. That path is unreachable for
the same kernel reason and was superseded by the broker. It is corrected here
and the second description is removed.

### 7.2 Git subcommands (implemented and deployed; live proof 2026-12-09)

Git dispatches its own subcommands through its exec path. `GIT_EXEC_PATH` is
dropped for every caller, so real Git always uses `/usr/lib/git-core`, whose
`git` entry was a symlink to the capability-bearing guard. Every subcommand exec
therefore failed: EACCES while the execute ACL lacked `wsgit`, then EPERM from
the capability-dumb check once the ACL was granted. `git fetch` and `git push`
could not complete.

The exec path now holds a **capless multicall frontend**
(`src/exec_client/main.rs`, installed as `/usr/lib/git-core/git`) that forwards
argv, the allowlisted environment and the client's actual stdin, stdout and
stderr to the caller-domain guard parent over an `AF_UNIX` **SeqPacket**
socketpair using `SCM_RIGHTS`. Four descriptors cross: 0, 1, 2 and a **private
reply socket** created by the client for that one request. The parent runs the
normal guard engine, including `normalize_multicall`, then execs real Git with
the first three installed as 0, 1 and 2, and answers on the fourth.

Descriptor passing is mandatory for correctness. Upstream `send-pack.c`
wires `pack-objects` stdout directly to the transport descriptor
(`po.out = args->stateless_rpc ? -1 : fd`), and `fetch-pack.c` feeds
`index-pack --stdin` from the sideband demultiplexer while reading the child's
stdout concurrently. A capture-and-return channel cannot carry a pack, and the
hook protocol's 1 MiB bound is far below one.

The frontend shall not point at an unguarded real Git. `normalize_multicall`
exists so that `git-commit --amend` invoked by path is still subject to the
commit rule; removing the guard from the exec path would open that bypass for
every subcommand.

Confinement is unchanged: the exec'd child still drops to `wsgit` with an empty
bounding set inside a policy-protected repo, and still runs as the caller
outside one. The frontend adds a channel and grants no privilege.

#### 7.2.1 Implementation shape

- **Policy child.** The broker handler forks a child that `dup2`s the three
  received descriptors onto 0, 1 and 2, `chdir`s to the client's cwd, and calls
  the SAME `run()` as a typed invocation. It therefore inherits the whole engine:
  privilege check, categories, sanitize, subcommand rules, ownership lock,
  sealed-repo check, CI contract, reconcile and the existing allow audit. The
  parent records the pid with that client's reply socket and reaps it
  asynchronously (`reap_pending`, `WNOHANG`) from the service loop, answering on
  the reply socket when it exits. It shall NOT wait inline: `remote-https` lives
  for the whole transfer, so an inline wait would stall `index-pack` forever.
  Every exit path from the service loop drains the remaining children
  (`drain_pending`) so no client is left waiting for a reply. The guard stays
  single-threaded, which is what makes this fork safe; both channels are driven
  from one poll loop in `hookbroker::service`.
- **Channel for every caller.** The exec path is capless for everyone, so root's
  own Git subcommands need the channel too. `execbroker::prepare` creates it
  unconditionally. Each guard invocation owns its own socketpair; a brokered
  child creates its own in turn, so nesting is recursive and bounded by Git's
  own process tree.
- **Close-on-exec discipline.** Both socket ends are `FD_CLOEXEC` in the parent,
  so neither leaks into a hook shell. The fork child clears the flag on the
  client end immediately before `execve` (`pass_to_child`).
- **The inherited socket is used directly, never reopened.** A socket inode has
  no filesystem path: `readlink /proc/self/fd/<n>` yields `socket:[inode]` and
  `open` of that path returns `ENXIO` (errno 6) at every mode, including 0666.
  Mode widening therefore fixes nothing and is not performed. The client reads
  and writes the descriptor it inherited (`exec_client/raw_fd_io.rs`), which
  needs no inode permission check because inheritance already granted access.
  Pipes DO reopen through procfs, which is why the hook client adopts its ends
  that way and the exec client cannot.
- **Concurrent clients are isolated (REQ-GGUARD-232).** One guard invocation's
  channel serves every Git helper it spawns, and Git runs them concurrently:
  `clone` keeps `remote-https` alive while `index-pack` runs. Two properties are
  therefore required. The channel is `SOCK_SEQPACKET`, so one `recvmsg` yields
  exactly one request; on a stream socket two requests interleave and a single
  read swallows both, discarding the remainder. And each request carries its own
  reply socket, so a response can only be read by the client that asked. A
  response written to the shared channel is readable by whichever client reads
  first, which produced `response version mismatch` and `fatal: index-pack
  failed` on every `git clone`. The request parser is a cursor over the one
  received message and never reads the socket again.
- **Guard-owned `GIT_EXEC_PATH`.** The caller's value stays dropped; the confined
  branch of `exec_env` injects `/usr/lib/git-core` so dispatch is deterministic
  and never derived from the sealed binary's own directory.
- **Repo-selecting variables are never forwarded.** `GIT_DIR`, `GIT_COMMON_DIR`,
  `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_NAMESPACE` and
  `GIT_ALTERNATE_OBJECT_DIRECTORIES` are absent from both the client allowlist
  and the parent's re-injection filter. The parent injects `GIT_DIR` from its OWN
  resolved git dir, so a forged value cannot aim the brokered Git at a repository
  the engine never checked.
- **`init` and `clone` resolve the target rather than the enclosing repo.** The startup
  `rev-parse --absolute-git-dir` runs before the new repository exists, so it
  answers for the repo containing the cwd. Injecting that value misdirected every
  brokered subcommand: `index-pack` wrote the fetched objects into the enclosing
  repository, the new repository's own object store stayed empty, and `clone`
  aborted with `trying to write ref 'refs/heads/main' with nonexistent object`.
  It also left the new repository without the ownership split, because the
  post-exec relock aimed at the enclosing git dir. `exec_scope::init_clone_git_dir`
  now derives the git dir from the same argv the scope decision already validates
  (`--bare` makes the target itself the git dir; `--separate-git-dir` wins; a bare
  `init` uses the cwd). The value stays guard-owned and is never read from the
  request. A target that does not exist yet is not locked or sealed-checked at
  startup; the post-exec relock claims it once Git has created it.
- **Sender identity.** The server end sets `SO_PASSCRED`, so the kernel attaches
  the sender's credentials to every request (`SCM_CREDENTIALS`). That pid is
  recorded with every decision. `SO_PEERCRED` is not used: on a socketpair it
  names the process that created the pair, which is the guard (REQ-GGUARD-239).
- **No alternate path.** With no channel, or on any refusal, the client exits 126
  and Git aborts.

### 7.3 Mandatory audit of brokered executions

The broker approves executions the user never typed. Every decision shall be
recorded in the verified root-owned sink before real Git runs:

- `event=exec-allow` and `event=exec-deny`, using the existing `v=1` grammar and
  REQ-GGUARD-091 percent encoding, with `argc`/`argN`/`subcommand` from
  `audit_argv_fields` so a brokered invocation is byte-identical in the log to a
  typed one.
- `channel=exec`, the requesting client pid, and a correlation id tying the
  exec to its parent invocation, so a whole `git push` can be reconstructed.
- **Fail-closed.** A sink failure yields `GuardUnavailable` and the exec does
  not happen. No evidence, no execution.
- Denials are recorded too. An unrecorded refusal is indistinguishable from a
  broker that never ran.

Today `should_audit_allowed` is `privileged && SUDO_GATED_SUBCOMMANDS.contains(sub)`,
so ordinary allows are unrecorded. This work closes that gap.

The sink shall be made kernel append-only (`FS_APPEND_FL`, `chattr +a`) on each
per-uid file and on the directory, applied by the installer. The guard does not
hold `CAP_LINUX_IMMUTABLE` and shall not be given it: that capability would also
grant `+i` on arbitrary files. `open_locked` shall verify the flag on an
existing file and fail closed when it is absent; the drift checker shall report
its absence CRITICAL. Clearing the flag is caught by the auditd rules in
`SPEC-AUDIT` 2.1.

Research, evidence and the rejected alternatives:
`docs/research/RESEARCH-GIT-EXEC-PATH-2026-12.md`.

### 7.4 Privileged hooks are brokered too (implemented)

Git prepends its exec path to a hook's `PATH`. `GIT_EXEC_PATH` is dropped for
every caller and injected only for the confined one, so a privileged hook
resolved `git` to `/usr/lib/git-core/git`, the capless exec client. That client
demands `WORKSPACE_GUARD_EXEC_FD`. A hook subprocess that closes inherited
descriptors, which is Python's `subprocess` default, leaves it with `EBADF` and
exit 126. Every Python `git` call in a root hook therefore failed, while the
shell calls beside it succeeded because a shell keeps the descriptor.

The hook channel is now created for a privileged caller whenever the repository
is in scope, and the privileged child receives the guard-owned hook client
`PATH`. A hook shebang resolves to `hookbin/bash`, the broker runs the hook in
the caller domain with `HOOK_PATH`, and `git` there is `/usr/bin/git`, the
guard. No descriptor is required, so the caller's subprocess semantics stop
mattering.

`GIT_EXEC_PATH` stays confined-only. Privileged helper dispatch keeps the exec
channel, so mediation and the `exec-allow` record are unchanged. The broker
itself is unchanged: `execute` already runs the hook as the original caller with
`env_clear()` and `PATH=HOOK_PATH`, and carries no privilege assumption.

REQ-GGUARD-233 records the requirement; regression 27 pins the two code sites.

### 7.5 Structural authorization survives the broker (implemented)

Three exemptions authorize a child by its parent process: the pull-generated
rebase (REQ-GGUARD-064), the internal `stash create`/`apply` snapshot
(REQ-GGUARD-183), and the submodule pin checkout/fetch (REQ-GGUARD-184). Each
read `/proc/self/status` for `PPid`.

That is correct for a typed invocation, where the engine runs in the guard
process. It is wrong for a brokered exec: the engine runs in a policy child the
guard parent forked, so `PPid` names the guard, and the sealed Git that issued
the command is never seen. All three exemptions were therefore dead through the
exec frontend.

The subject is now explicit. `read_ppid_of(client)` reads
`/proc/<client>/status` when a client pid is supplied and `/proc/self/status`
otherwise. `run()` derives the client from the brokered context, whose pid came
from `SO_PEERCRED` on the inherited socketpair: unforgeable, and provably a
descendant of this invocation. The client was exec'd by the sealed real Git
through the exec-path frontend, so its parent is that Git. An unreadable pid
denies; it never falls back to self.

The same probe carries a fourth exemption (REQ-GGUARD-236). `stash` is
sudo-gated, so root may run it, but the builtin forks `update-index`,
`commit-tree` and `update-ref`, which the unconditional block list denied even
to root: `sudo git stash` was impossible on this host. Index and object
plumbing forked by a sealed Git running `stash`, `merge`, `rebase`, `am` or
`pull` is now authorized. The block list itself is unchanged: a caller typing
the same verb has a shell parent and is still denied. `reset`, `clean`, `gc` and
`prune` are excluded from the exemption.

REQ-GGUARD-236/237 record the requirements; regression 30 pins the code sites.

**Correction (REQ-GGUARD-239).** The paragraph above says the client pid came
from `SO_PEERCRED` and was a descendant. It was neither. On a socketpair
`SO_PEERCRED` names the process that created the pair, which is the guard, so
`read_ppid_of(client)` resolved the guard's own parent and all four exemptions
stayed dead through the broker. The unit test asserted `client == own pid`,
where creator and sender are the same process, so it could not see this. A
non-root `git merge --no-ff` failed on `BLOCKED: git stash create`.

The mechanism is now:

1. **Sender.** `SO_PASSCRED` on the server end; the pid comes from each
   message's `SCM_CREDENTIALS` record. No record, no service.
2. **Parent.** `exec.rs` records the pid of the sealed Git it forked and the
   subcommand the engine validated (`ExecChannel::bind_launched`). A parent is
   attested only when the sender's `PPid` equals that pid. The guard reads the
   sender's world-readable `/proc/<pid>/status` and nothing of the sealed Git's,
   so no ptrace-class access and no new capability are involved.
3. **Domain.** The record is made only when that Git is confined as `wsgit` or
   the caller is operator root. Out of scope, Git runs as the calling uid and a
   caller-written hook is its direct child, so nothing is attested.
4. **Repository.** `lineage::SealedParent::attest` compares the request's
   canonical git dir with the parent's. A different repository carries no
   parent. A nested repository counts only for root and only for the submodule
   pin.
5. **Fail closed.** A brokered request without an attested parent authorizes
   nothing. Typed invocations keep the `/proc` parent probe.

**New worktrees (REQ-GGUARD-241).** `git worktree add` forks `update-ref` or
`symbolic-ref`, then `reset --hard --no-recurse-submodules`. It names the new
worktree only through `GIT_DIR` and runs the children from the caller's
directory. The broker drops `GIT_DIR`, so an ordinary request would resolve to
the caller's checkout and the reset would destroy uncommitted work there.

The client therefore reports `GIT_DIR` as `WORKSPACE_GUARD_GIT_DIR_HINT`.
`worktree_add::resolve_target` accepts it only for a direct child of a launched
`worktree` Git, only for the exact argv shapes, and only when it names a new and
empty worktree of the same repository. The policy child then enters that
worktree before the engine runs. `worktree` is not a general parent: the
attestation carries its own scope and satisfies no other exemption.

`worktree_add::worktree_root` also gives `gitdir::lock_at` and `reconcile` the
checkout that belongs to a linked git dir, so `config/*.yaml` and the other
policy files are locked there (REQ-GGUARD-242).

Residual, unchanged from the original design: the exemptions trust every direct
child of the sealed Git. In scope those children are the capless exec client,
the capless hook client, and whatever Git execs as `wsgit` with an empty
bounding set. The policy lists are unchanged.

Regression 31 pins the code sites. `lineage/tests.rs` and
`execbroker/sender_tests.rs` are the executing unit evidence; G36 is the guest
probe.

### 7.6 The local transport shell (implemented)

Git's local transport does not spawn `git-upload-pack` directly. `connect.c`
builds the command string `git-upload-pack '<path>'` and sets `use_shell`, so the
child execs an **absolute** `/bin/sh` with `-c`. Neither `PATH` nor `GIT_EXEC_PATH` nor
the `git-*` helper symlinks can reach an absolute path, and `file://` and
`--no-local` take the same shell route. `ext::` is refused by the protocol
allowlist.

That shell is the capability-bearing guard. The confined `wsgit` identity has an
empty bounding set, so the kernel refuses execve with `EPERM` under the
capability-dumb safety check, and the clone dies with
`cannot exec 'git-upload-pack ...': Operation not permitted`.

The guard therefore gives the confined child a private view of that one path:

1. In the **parent**, `exec::mountns::prepare` validates that
   `/usr/lib/git-core/git` is a root-owned regular file and resolves `/bin/sh`
   through its symlinks to the real file (`/usr/bin/dash`). Both ends are
   guard-owned trust boundaries; a caller-writable one is refused.
2. In the **child**, after fork and **before** the capability drop,
   `exec::mountns::apply` issues three allocation-free syscalls through
   `linux_ffi`: `unshare(CLONE_NEWNS)`, `mount("/", MS_REC|MS_PRIVATE)`, and
   `mount(client, target, MS_BIND)`. Propagation is made private first so the
   bind can never reach the host peer group.
3. The child execs `/bin/sh`, which is now the capless exec client. `sh_lane`
   recognises exactly a shell `-c` operand of the form `<helper> '<path>'` for
   `git-upload-pack`,
   `git-receive-pack` and `git-upload-archive`, decodes Git's `sq_quote_buf`
   escaping, and forwards `[helper, path]` as an ordinary brokered exec. Any
   other command shape is refused: the client is not a shell and never becomes a
   general command channel.
4. The parent runs the full engine on that argv, so policy is enforced there.
   `args.rs` treats the helper's directory operand as the repo location, because
   real Git enters that directory itself and the ownership lock must target the
   same repository rather than the caller's enclosing one.

The namespace is created in the child, never the parent. The parent keeps the
real shell because it executes brokered hooks through `/bin/bash`, and a hook
that reaches for `sh` must find a working shell rather than a client with no
channel. The namespace dies with the child: no host mount, diversion or file is
changed, and there is nothing to uninstall or roll back.

`cap_sys_admin` is added to the workload file-capability set solely for
`unshare(CLONE_NEWNS)`. It is never loaned to the child, whose bounding set is
emptied immediately afterwards.

Proof is a live in-scope clone: the destination must be inside the protected
tree, because an out-of-scope destination runs unconfined as the calling uid and
would pass without exercising any of this.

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
 6. Re-own `.git`: policy paths to root and sealed immutable, mutable paths to
    root with a named `wsgit` grant, `.git` itself root-owned `0o775` with the
    ACL and no sticky bit. A `.git` **file** is locked `0o644` root-owned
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
- `.git` is root-owned `0o775`, carries the `wsgit` ACL entry, and has no sticky
  bit; its policy paths are sealed immutable.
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

The default ACL is applied to the repository root only and never recursively, per
4.4. This is exposed as an operator make target, never as an agent capability.

## 12. Rollback

This section covers leaving the `wsgit` delivery for good. A failed install puts
the previous guard back instead (REQ-GGUARD-243).

Restore the file capability on `sealed/git`, remove the `wsgit` ACL entries from
the git dir and from mutable Git state, restore the guard execute mode, and
restore the previous delivery mode. Mutable state is already root-owned (4.2,
4.8), so rollback does not re-own it. The `wsgit` account and its state
directories may remain.

## 13. Attack surface register

Surfaces introduced or left by this design, with the neutralising control.
`S`-numbers are referenced from the sections above. Evidence is the code review
of 2026-11-28; each control requires a guest probe before adoption.

### 13.1 Escalation: must be closed before ship

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S1 | `chown` follows a symlink in a git-dir entry → arbitrary target owned by `wsgit` | no-follow `lchown`, or skip symlinks | 4.6 |
| S2 | `setxattr` follows a `.git` symlink → arbitrary ACL grant | `lsetxattr`/`lgetxattr` + refuse before write | 4.5, 4.6 |
| S3 | `.git` gitfile gets directory mode `0o775` | branch on file type; lock gitfile `0o644`; resolve real gitdir | 4.6 |
| S4 | Grant applied before the scope check → caller-chosen path ACL'd | scope selects the identity: out of scope runs capless as the caller, no grant | 4.7 |
| S21 | Agent-writable `config/` directory → unlink and recreate a root-owned policy file agent-owned, defeating every file-level lock | `config/` is a root-owned policy directory with no named grant; direct `*.yaml` children are policy; runtime config lives outside `config/` | 4.4.2 |

### 13.2 Confinement and cross-user

| ID | Surface | Control | Section |
|----|---------|---------|---------|
| S5 | Shared uid → any `wsgit` process reads any repo's Git state | accepted, single-operator; documented | 2.1 |
| S6 | Private keys readable by `wsgit` via ACL | withdraw key ACLs; agent socket only; key file stays `0600 root:root` | 6.1 |
| S7 | `SSH_AUTH_SOCK` forwarded → persistent lateral movement | forward only for fetch/push/ls-remote; strip otherwise; the wrapper resolves the provisioned socket and ignores the caller's | 6.1 |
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
| S16 | `git maintenance` exec `EPERM` | **DIAGNOSED 2026-12-02; frontend deployed 2026-12-06.** Two stacked barriers: missing `wsgit` execute ACL (EACCES), then the kernel capability-dumb check (EPERM). The errno difference is which barrier each run reached. The capless exec-path frontend of 7.2 is deployed and fetch/push complete; a maintenance-fork re-probe is still owed to close the row | 13.6 |
| S17 | `DISPLAY`, `WAYLAND_DISPLAY`, `SHELL`, `PWD` allowed through | probe access; strip display vars for non-interactive subcommands | 3.3 |
| S18 | Wrapper `--origin-user` injectable via a crafted URL | argv allowlist probe; require marker as well as euid | 6.1 |

### 13.5 Already neutralised: no new control

- **Loader injection.** The child environment is an allowlist. `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `PATH`, `XDG_CONFIG_HOME` never reach real Git (3.3).
- **Command-line config injection.** `core.pager`, `core.sshCommand`,
  `core.hooksPath`, `alias.*`, `include.path`, `credential.helper`,
  `protocol.*.allow` and the rest of the dangerous list are already blocked.
  S11 is the residual gap within that channel.
- **Capability inheritance.** The child clears inheritable and ambient sets and
  drops the bounding set before the uid switch (3.1).

### 13.6 S16 closed: two stacked barriers

S16 is diagnosed. `fatal: cannot exec 'maintenance': Operation not permitted`
in the QEMU guest and `Permission denied` on the host were **different layers
of the same failure**. They form one diagnosis.

1. **EACCES.** `/usr/bin/git` granted execute to the fleet login accounts but
   not to `wsgit`, because `guard_fleet_login_accounts` excludes it (nologin
   system uid). Real Git runs as `wsgit` and execs every subcommand through
   `/usr/lib/git-core`, which resolves to the guard. Fixed: the grant is now
   part of `guard_restrict_guard_exec`, with a drift check and a shell
   regression.
2. **EPERM.** With the ACL granted, the errno changed to `Operation not
   permitted`. `/usr/bin/git` carries
    `cap_chown,cap_dac_override,cap_fowner,cap_setgid,cap_setuid,cap_setpcap,cap_sys_admin=ep`.
   The effective bit makes it capability-dumb, and the confined child's
   bounding set is empty, so `P'(permitted)` cannot cover `F(permitted)` and
   execve fails. No permission change can alter this.

The errno difference between host and guest is therefore explained by which
barrier each run reached, and the earlier instruction to diagnose rather than
assume is satisfied. The capless exec-path frontend of 7.2 is now deployed:
`/usr/lib/git-core/git` is a root-owned regular file carrying no file capability,
and agent-side `git fetch` and `git push` complete through it (live push
2026-12-09). The frontend removes the capability-dumb barrier for every brokered
subcommand exec.

Evidence and the rejected alternatives:
`docs/research/RESEARCH-GIT-EXEC-PATH-2026-12.md`.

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
| G17 | the exec-path frontend carries no file capability | IMPLEMENTED: installer refuses any capability on the client; proof pending deploy |
| G18 | an agent `git fetch` completes against the allowed destination | NOT PROVEN: deploy pending; also closes G12 |
| G19 | an agent `git push` completes end to end | NOT PROVEN: deploy pending; also closes G12 |
| G20 | `git-commit --amend` invoked by path is refused by the commit rule | IMPLEMENTED: the policy child runs the same engine and `normalize_multicall`; probe pending |
| G21 | a pack larger than 1 MiB transfers | NOT PROVEN: descriptor passing implemented, deploy pending |
| G22 | with no channel the frontend exits nonzero and Git aborts | IMPLEMENTED: client exits 126 with no `WORKSPACE_GUARD_EXEC_FD` |
| G23 | the brokered child still has an empty bounding set and runs as `wsgit` | IMPLEMENTED: unchanged `execve_real_git` drop; probe pending |
| G24 | a non-fleet uid still cannot execute `/usr/bin/git` (G13 unchanged) | PASS: the execute ACL is unchanged by this work |
| G25 | every brokered exec writes `event=exec-allow` before real Git runs | IMPLEMENTED: `execbroker::audit_allow`, fail-closed |
| G26 | every brokered refusal writes `event=exec-deny` | IMPLEMENTED: policy child and protocol refusals both record |
| G27 | a sink failure aborts the exec with `GuardUnavailable` | IMPLEMENTED: allow path returns exit 3 |
| G28 | sink files and directory carry `FS_APPEND_FL`; truncate and unlink fail even as root | IMPLEMENTED: installer seals both; root-side proof pending deploy |
| G29 | a sink file missing the append-only flag is CRITICAL drift and fails closed at open | IMPLEMENTED: `audit_sink` fails closed; `guard-drift` reports the directory and every `git-*.log` |
| G30 | mutable git-dir state is root-owned with a named `wsgit` grant, `.git` carries no sticky bit, and policy paths are sealed immutable (4.8, REQ-GGUARD-224/234) | IMPLEMENTED: `gitown` owns and ACLs every mutable subtree; `check` verifies owner, mode, grant and the policy seal. Regression 26 proves the kernel rename rule live; regression 28 proves the installer seal |
| G31 | a privileged invocation brokers its hooks, so a hook's `git` is the guard and a hook subprocess that closes inherited descriptors still works (7.4, REQ-GGUARD-233) | IMPLEMENTED: `exec.rs` creates the hook channel for a privileged in-scope caller; `exec_env` injects the hook client PATH for it. Regression 27 pins both |
| G33 | an approved porcelain's index/object plumbing child is authorized structurally, and a caller-typed one stays blocked (7.5, REQ-GGUARD-236) | IMPLEMENTED: `internal_plumbing_approved` requires a sealed Git parent running stash/merge/rebase/am/pull; the config block list is unchanged |
| G34 | a structural parent probe resolves the requesting client's parentage under the broker (7.5, REQ-GGUARD-237) | SUPERSEDED by G36: the client pid came from `SO_PEERCRED`, which names the guard on a socketpair, so the 064/183/184 exemptions stayed dead through the frontend |
| G36 | the guard that launched Git attests a brokered child's parent; a non-root non-fast-forward merge completes in scope and typed `stash`/plumbing verbs stay blocked (7.5, REQ-GGUARD-239) | IMPLEMENTED: `SCM_CREDENTIALS` sender, `bind_launched` direct-child check, `SealedParent::attest` repository binding. Unit evidence green in both feature modes. The G36 block of `e2e-wsgit-surfaces.sh` PASSED on 2026-12-27 in a QEMU guest (git 2.43.0), run on its own: clean and dirty merges, diverged `pull --rebase` that transfers its own objects (REQ-GGUARD-240), typed verbs blocked. It has NOT passed inside `make test-vm-guard`, which stops at earlier gates (RESEARCH-GIT-EXEC-PATH-2026-12 section 20.6) |
| G37 | an agent adds, edits, commits in and moves linked worktrees in scope, and sets and clears a worktree lock; uncommitted work in the main checkout survives; policy files are locked in the worktree; typed `reset`/`update-ref`/`symbolic-ref` stay blocked; root removes and prunes (7.5, REQ-GGUARD-241/242) | PASS: `scripts/podman/e2e-worktree.sh` passed on 2027-01-01 in a QEMU guest (git 2.43.0) as part of `e2e-host-exec.sh`, which then stops at the open G9 break. G36 passed again in the same guest. `make test-vm-guard` itself still stops earlier, at the shell-guard install (RESEARCH-GIT-EXEC-PATH-2026-12 section 20.6) |
| G35 | a policy directory is claimed at the directory, so a root-owned policy file cannot be unlinked and recreated by the agent (4.4.2, REQ-GGUARD-238, S21) | IMPLEMENTED: `POLICY_DIR_PATHS` compiled from `policy_dir_paths` drives `gitdir::lock_at`, `gitacl::own_worktree_acls` and reconcile; deployed `0fd6e19`. Live agent probe over 33 repositories: 33 directories `root:root 0755`, 0 directory holes, 0 file holes, 33 create probes refused, 27 non-policy entries still editable, fresh clone protected. Executing unlink probe: `rm` of a root-owned `0644` policy file carrying **no immutable flag** returned `Permission denied` and the file survived, so the refusal is the directory permission alone; a control unlink in an agent-writable directory succeeded. `bb44d19` moves the ownership split and ACL walk after every ownership claim, so a fresh clone is also editable in one pass: template, subdirectory, source tree and Makefile verified editable with no second invocation, and 35 existing repositories healed |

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

Each was a real defect rather than a probe artifact. All are fixed and covered by the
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

When these gates were built, `git worktree add` could not complete, because it
forks `reset --hard`. REQ-GGUARD-241 resolved that on 2027-01-01 without
unblocking the typed verb (7.5, G37). G10 still constructs the gitfile directly,
because it needs an agent-owned, world-writable one.

### 15.2 Why G14 is only partially proven

`is_wsgit_caller()` requires both `euid == wsgit` and the session marker. The
unit test `is_wsgit_caller_requires_uid_and_session_marker` asserts the negative
branch: without the marker the uid alone is never sufficient. It does not prove
the positive branch, because setting the marker in a test needs `env::set_var`,
which is banned in tests.

A guest probe is also impossible. `wsgit` is not a fleet login uid, so the guard
execute ACL denies it, which is exactly what G13 proves.

**Correction 2026-12-02.** The paragraph above previously said the nested path
arises when real Git forks a guarded child through the exec-path frontend. At
that time the frontend was the capability-bearing guard, and the confined
child's empty bounding set made execve fail with EPERM (13.6), so the nested path
was unreachable.

**Update 2026-12-09.** The capless frontend of 7.2 is now deployed, so the
brokered exec arrives at the caller-domain parent, which runs the engine; the
`wsgit`-caller branch of `check_privileges` is exercised by the exec'd child
rather than by an exec of the guard. The nested path is reachable, and a positive
branch probe is now possible through it. G14 must be re-proven against that path,
and its PARTIAL status stands until the probe lands.

The positive branch is therefore exercised only by the passing functional Git
run; no dedicated assertion covers it. This is recorded as a gap.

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
