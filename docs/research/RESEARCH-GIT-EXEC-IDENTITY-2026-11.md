# Research: Git execution identity and capability architecture

**Date:** 2026-11-28
**Status:** COMPLETE
**Type:** Research / feasibility and security review
**Question:** is a dedicated unprivileged Git uid (`wsgit`) the correct
architecture for HG-01, and is it feasible on this platform?
**Decision record:** [ADR-0001](../decisions/ADR-0001-git-execution-identity.md)
**Design:** [SPEC-GIT-WSGIT](../specifications/SPEC-GIT-WSGIT.md)

---

## 1. Method

- Read-only inspection of the host: kernel version, kernel config, active LSM
  stack, installed file capabilities, and the compiled lock policy.
- Read-only review of the guard source: `exec.rs`, `main.rs`, `gitdir.rs`,
  `reconcile.rs`, `agent_identity.rs`, `child_env.rs`, `src/git_ssh.rs`.
- Online primary sources: kernel documentation, man pages, Git source and
  commit history, and upstream project documentation.
- No exploit was run on the host. No host state was changed.

## 2. Platform facts observed

| Fact | Value | Source |
|------|-------|--------|
| Kernel | `7.1.8` | `uname -r` |
| Landlock compiled | `CONFIG_SECURITY_LANDLOCK=y` | `/boot/config-7.1.8` |
| Landlock in LSM list | yes | `CONFIG_LSM`, `/sys/kernel/security/lsm` |
| Landlock securityfs dir | **absent** | `/sys/kernel/security/` |
| AppArmor | active | `/sys/kernel/security/apparmor` |
| Guard caps | `cap_chown,cap_dac_override,cap_fowner,cap_setpcap=ep` | `getcap /usr/bin/git` |
| SSH wrapper caps | `cap_dac_override=ep` | `getcap` |
| `.git` lock | ownership only, no `chattr +i` | `config/shared_locked_paths.yaml` |

The missing Landlock securityfs directory means the ABI version could not be
read. Landlock therefore cannot be assumed available. Any design that depends
on it must first pass a runtime probe.

## 3. Findings

### F1. The guard is already root-equivalent

`CAP_CHOWN`, `CAP_FOWNER`, `CAP_DAC_OVERRIDE` and `CAP_SETPCAP` each convert to
uid 0 with a few lines of code. `CAP_CHOWN` alone lets the holder take ownership
of a setuid-root binary and rewrite it.

Sources:
- [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [Linux capabilities: dropping root without losing function](https://www.bigiron.cc/guides/linux-capabilities-dropping-root-without-losing-function)
- [Linux capabilities abuse](https://bipi.in/blog/linux-capabilities-abuse-cap-setuid-dac)

Consequence: adding `CAP_SETUID` and `CAP_SETGID` for a uid switch does not
change the guard's trust class. The guard is the root-equivalent anchor in every
option. The meaningful question is what **real Git and its children** hold.

### F2. Git checks ownership of three paths

`ensure_valid_ownership` in `setup.c` checks the gitfile, the worktree and the
gitdir. A `wsgit` process inside an agent-owned worktree fails the check.

Source: [git/setup.c](https://github.com/git/git/blob/master/setup.c),
[commit 3b0bf27](https://github.com/git/git/commit/3b0bf2704980b1ed6018622bdf5377ec22289688).

### F3. `safe.directory` is protected configuration

It is honored in system, global and command scope, never in repository config.
The guard already injects it through `GIT_CONFIG_COUNT`, which is command scope.
That mechanism keeps working under `wsgit`; no new config file is required.

Sources: [safe.adoc](https://code.googlesource.com/git/+/HEAD/Documentation/config/safe.adoc),
[commit 779ea93](https://github.com/git/git/commit/779ea9303a7de3d618f3b0e329ebb89529ab3285).

### F4. `no_new_privs` defeats file-capability delivery

With `no_new_privs` set, `execve` ignores file capabilities. Executing a
file-capability binary still clears the ambient set and grants nothing.

Sources: [no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html),
[capabilities across execve](https://debtman.dev/lab/linux-capabilities).

Consequence: Landlock needs `no_new_privs` for unprivileged enforcement, so it
cannot coexist with the current file capabilities on `sealed/git` and
`git-ssh-wrapper`. Combining them would force ambient `CAP_DAC_OVERRIDE` back
onto every child, which is the exact property HG-01 removed.

### F5. Landlock binds privileged processes, but has gaps

A sandboxed process stays bound by its domain whatever capabilities it holds.
Ptrace restrictions are built in. Abstract unix sockets and signals need ABI 6
scoping or seccomp. Capability rules need ABI 12.

Sources: [Landlock threat model](https://lists.openwall.net/linux-kernel/2026/07/07/2674),
[Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html),
[abstract socket escape report](https://kernsec.org/pipermail/linux-security-module-archive/2023-October/040424.html).

### F6. Idmapped mounts are not feasible

Creating an idmapped mount requires `CAP_SYS_ADMIN` in the initial user
namespace. There is no unprivileged path.

Sources: [LWN: ID-mapped mounts](https://lwn.net/Articles/896663/),
[mount_setattr(2)](https://kernel.googlesource.com/pub/scm/linux/kernel/git/brauner/man-pages/+/refs/heads/mount_setattr/man2/mount_setattr.2).

### F7. AppArmor is a weaker fit here

AppArmor is purely restrictive and cannot grant access. With
`CAP_DAC_OVERRIDE` present, confinement is partly advisory. Profiles are
root-managed, and `no_new_privs` can block profile transitions.

Sources: [apparmor.d](https://apparmor.net/man/master/apparmor.d/),
[apparmor list: dac_override](https://lists.ubuntu.com/archives/apparmor/2015-October/008737.html).

### F8. A direct real-world precedent exists

The `agor` project runs Git as a daemon user while agents write the worktree.
It hit three concrete failures: parent-directory ownership, ACL mask collapse
when a file is created with mode `600`, and an SDK that called `chmod` after
creation. The fix was an explicit `m::rwX` in both access and default ACLs.

Source: [agor PR #531](https://github.com/preset-io/agor/pull/531).

This is the same architecture as `wsgit`, and it documents the operational
pitfalls we must design for.

### F9. Upstream practice

Nix uses a root daemon plus dedicated build uids, and explicitly rejected
setuid helpers. Gitolite uses one `git` uid, but access is remote through an
sshd forced command rather than a local uid switch.

Sources: [Nix multi-user](https://github.com/NixOS/nix/blob/master/doc/manual/source/installation/multi-user.md),
[Nix issue #59](https://github.com/NixOS/nix/issues/59),
[gitolite internals](https://gitolite.com/gitolite/internals.html).

### F10. The decisive difference is policy integrity

The current lock chowns `.git` to root but sets no immutable flag. Real Git
holds `CAP_DAC_OVERRIDE`, so it bypasses that ownership. A compromised Git can
rewrite `.git/config` and `.git/hooks`. A planted hook then runs as whoever next
invokes Git, including root during deployment.

Under `wsgit`, real Git holds no capability. It cannot write root-owned policy
files at all. Policy integrity survives a full Git compromise.

This argument is stronger than the "empty bounding set" argument recorded in
the 2026-11-15 decision log.

### F11. No-follow syscalls are mandatory when the caller holds CAP_CHOWN

`chown(2)` and `setxattr(2)` follow symlinks. A guard that holds `CAP_CHOWN` and
`CAP_FOWNER` and walks a caller-writable tree therefore turns any symlink entry
into an arbitrary-ownership or arbitrary-ACL primitive. The `l`-prefixed forms
(`lchown`, `lsetxattr`, `lgetxattr`) do not follow.

Source: [chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html),
[setxattr(2)](https://man7.org/linux/man-pages/man2/setxattr.2.html),
[symlink(7)](https://man7.org/linux/man-pages/man7/symlink.7.html).

Consequence: the ownership split must skip symlinks or use no-follow syscalls.
This was found by code review of the implementation rather than by the platform survey.

### F12. `.git` is not always a directory

In a submodule and in a linked worktree, `.git` is a regular file containing a
`gitdir:` pointer. Applying a directory mode to it is wrong, and the real gitdir
must be resolved from the pointer before the split is applied.

Source: [gitrepository-layout(5)](https://man7.org/linux/man-pages/man5/gitrepository-layout.5.html),
[git-worktree(1)](https://git-scm.com/docs/git-worktree).

### F13. File capabilities are granted to any executor

A world-executable binary with file capabilities grants them to every local uid
that execs it. Restricting execute access by ACL is the only way to bound who
can reach the identity the guard switches to.

Source: [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

### F14. tmpfs state does not survive reboot

`systemd-tmpfiles` recreates directories declared in `tmpfiles.d` at boot and leaves
their contents untouched. A trust store placed in `/run` is therefore reset on every
reboot. For SSH `known_hosts` that means re-TOFU and a MITM window.

Source: [tmpfiles.d(5)](https://man7.org/linux/man-pages/man5/tmpfiles.d.5.html).

### F15. The child environment allowlist already blocks loader injection

`config/git_guard_environment.yaml` is an allowlist compiled into the binary by
`build.rs`. `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH` and `XDG_CONFIG_HOME` are not
on it. `HOME` **is** on it and is caller-controlled, so it must be overridden
rather than stripped.

Verified by reading the allowlist and `child_env.rs`. No online source needed.

## 4. Options considered

| Option | Real Git holds | Policy survives Git bug | Verdict |
|--------|----------------|-------------------------|---------|
| A: drop bounding set only | `CAP_DAC_OVERRIDE` | no | insufficient |
| A+: Landlock plus ambient caps | `CAP_DAC_OVERRIDE`, confined | no, `.git` stays writable | rejected (F4, F5, F10) |
| B1: guard switches to `wsgit` | nothing | yes | **selected** |
| B2: root daemon spawns `wsgit` | nothing | yes | later hardening |
| Idmapped mounts | n/a | n/a | infeasible (F6) |
| AppArmor profile | `CAP_DAC_OVERRIDE` | partly | weaker fit (F7) |

B2 moves the attack surface into a root daemon reachable over a socket. Since
the guard is already root-equivalent (F1), B1 does not worsen the trust class
and is materially smaller. B2 remains the future hardening path.

## 5. Feasibility gates

Each gate must pass in a disposable QEMU guest before adoption.

1. **G1 zero-capability child.** Guard gains `cap_setuid,cap_setgid`. Order:
   drop the bounding set while still privileged, then `setgroups`,
   `setresgid`, `setresuid`, then `no_new_privs`, then `execve`. The child
   reports empty Eff, Prm, Inh, Amb and Bnd.
2. **G2 ownership split.** `.git` stays root-owned and sticky with an ACL
   granting `wsgit` `rwx`. `wsgit` then cannot remove the sticky bit or unlink
   root-owned policy files. Mutable state is `wsgit`-owned.
3. **G3 Git runs in the agent worktree.** `safe.directory` injection keeps
   working under the new uid.
4. **G4 worktree access.** Default ACLs with an explicit mask let the agent
   edit files Git created, and let Git read and replace agent files. Covers the
   mode-`600` and umask cases from F8.
5. **G5 hooks.** Hooks execute as `wsgit`. Root-owned hooks and config stay
   untamperable. Nested guard calls resolve the origin identity.
6. **G6 SSH.** `git-ssh-wrapper` carries no file capability. No private key is
   readable by `wsgit`. Fetch and push work through the agent socket, forwarded
   only for `fetch`, `push` and `ls-remote`. `known_hosts` lives in a persistent
   `wsgit`-owned `0o700` directory under `/var/lib`.
7. **G7 migration.** Existing repositories migrate idempotently. Rollback
   restores the file-capability model.
8. **G8 Landlock probe.** Record the ABI. If present, Landlock is an optional
   extra layer, never a dependency.

### 5.1 Attack surface gates (added 2026-11-28)

The implementation review produced eighteen surfaces, registered as S1..S18 in
[SPEC-GIT-WSGIT](../specifications/SPEC-GIT-WSGIT.md) section 13. Gates G9 through
G16 prove the neutralising controls:

| Gate | Asserts | Surfaces |
|------|---------|----------|
| G9 | a symlink canary in `.git` keeps its owner, mode and ACL | S1, S2 |
| G10 | a `.git` gitfile is `0o644` root-owned; the real gitdir gets the split | S3 |
| G11 | out-of-scope `git init <path>` runs capless as the caller; no ACL written, no ownership change | S4 |
| G12 | no private key is `wsgit`-readable; fetch/push work via the agent socket | S6, S7 |
| G13 | the guard execute ACL denies a non-fleet uid | S9 |
| G14 | a nested guard as `wsgit` without the session marker is treated as ordinary | S10 |
| G15 | a caller-set `HOME` does not survive; the trust store persists across a simulated reboot | S14, S15 |
| G16 | the ten missing dangerous keys and `init --template` are blocked | S11, S12 |

S5 (shared uid) and S8 (default ACL inheritance) are accepted and documented
without a gate. S13 (fail-closed pre-exec grant) is covered by a dedicated ACL-failure
probe. S16, S17 and S18 require diagnosis probes before they can be closed.

**Update 2026-12-01.** The register grew to S1..S20. S19 is the wrapper allowlist
bypass via uncontained `ssh`; S20 is key material residing in a `wsgit`-owned
agent address space. G12 is re-opened: its earlier PASS rested on a DNS-failure
assertion that could not distinguish "ssh ran" from "ssh never ran", and no agent
fetch or push had ever succeeded. S16's closure is withdrawn; it reproduces on
the host. See SPEC-GIT-WSGIT 6.1 and 15.3, and ADR-0001's 2026-12-01 amendment.

## 6. Residual risks

- `wsgit` owns refs and objects, so a compromised Git can still rewrite
  history. The guard remains the command gate.
- The guard stays root-equivalent. Its size and audit quality are the control.
- ACLs add a failure mode that ownership alone did not have. A file created
  with mode `600` collapses the mask and removes `wsgit` access. An operator
  repair path is required.
- **One shared uid gives no per-repository or per-user confidentiality of Git
  mutable state.** Accepted for a single-operator host (ADR-0001 amendment
  decision 1). Per-user identities remain the upgrade path.
- **A default ACL is a permanent grant.** Files created later in a granted
  directory inherit `wsgit` access. Bounded by limiting default ACLs to the
  worktree root and the git dir.
- **The agent's global git config no longer applies** to real Git, because
  `HOME` is overridden. Functional loss; also removes agent-controlled global
  `core.hooksPath`.
- Superseded: the earlier residual "a compromised `wsgit` process can read every
  provisioned SSH key" no longer holds. Key ACLs are withdrawn in favour of
  agent-socket connect access (ADR-0001 amendment decision 2).

## 7. Conclusion

B1 is the correct architecture for the stated goal. It is feasible on this
platform, subject to gates G1 through G7 and the attack surface gates G9 through
G16. Landlock is not required and must not be relied upon. The current
file-capability model remains the shipping baseline until every gate passes.

The implementation review found four escalation-class defects (S1..S4) in the
first working version. They are design defects rather than platform limits, and each
has a concrete control. Adoption is blocked until those controls are proven in
a guest.
