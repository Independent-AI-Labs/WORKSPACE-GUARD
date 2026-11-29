# ADR-0001: Git execution identity

**Date:** 2026-11-28
**Status:** ACCEPTED
**Deciders:** operator
**Supersedes:** the interim implementation note in
[AUDIT-HARDENING-2026-11](../AUDIT-HARDENING-2026-11.md) (2026-11-15 decision log)
**Research:** [RESEARCH-GIT-EXEC-IDENTITY-2026-11](../research/RESEARCH-GIT-EXEC-IDENTITY-2026-11.md)
**Design:** [SPEC-GIT-WSGIT](../specifications/SPEC-GIT-WSGIT.md)

---

## Context

HG-01 established that real Git and every child it spawns inherited
`CAP_DAC_OVERRIDE`. The 2026-11-20 remediation removed the ambient loan and
placed `cap_dac_override=ep` on `sealed/git` as a file capability. Children now
inherit nothing. That fix is tested: 68 QEMU claims pass.

One residual remained. Real Git itself still holds `CAP_DAC_OVERRIDE`, and its
bounding set is not cleared. Research finding F10 shows why this matters more
than the bounding set: the `.git` lock is ownership-only, so a compromised Git
bypasses it and can rewrite `.git/config` and `.git/hooks`. A planted hook then
executes as the next caller, including root during deployment.

The 2026-11-15 decision log selected a dedicated uid subject to QEMU
validation, but recorded the rationale as "empty capability sets". That
rationale is incomplete. The controlling property is policy integrity under a
full Git compromise.

## Decision

Adopt **B1**: the guard switches real Git to a dedicated unprivileged system
identity `wsgit`, which holds no capabilities.

1. `wsgit` is a system uid with no login shell and no capabilities.
2. The guard gains `cap_setuid` and `cap_setgid`. It remains the single
   root-equivalent trust anchor, as it already is today (F1).
3. `sealed/git` and `git-ssh-wrapper` carry **no** file capability.
4. The child exec path drops the bounding set, clears inheritable and ambient
   sets, switches group and user, sets `no_new_privs`, then execs real Git.
5. Root owns policy-bearing paths. `wsgit` owns mutable Git state.
6. `.git` stays root-owned and sticky, with an ACL granting `wsgit` `rwx`.
   `wsgit` therefore cannot remove the sticky bit or unlink root-owned files.
7. The agent-owned worktree is shared with `wsgit` through POSIX ACLs with an
   explicit mask.
8. The current file-capability model stays the shipping baseline until every
   feasibility gate G1 through G7 passes in QEMU. The 2026-11-28 amendment adds
   attack-surface gates G9 through G16 to the same condition.

## Amendment 2026-11-28: attack surface review

A code review of the implemented design found eighteen surfaces (S1..S18 in
[SPEC-GIT-WSGIT](../specifications/SPEC-GIT-WSGIT.md) section 13). Four are
escalations and must close before ship: symlink-following `chown`, symlink-
following `setxattr`, directory mode applied to a `.git` gitfile, and an
ownership grant applied before the repository scope check.

Three operator decisions resolve the design forks the review exposed:

1. **Isolation: single-operator, documented.** One shared `wsgit` uid is kept.
   Cross-repository read of Git mutable state is accepted and written down, not
   hidden. Guard execute access is restricted to the fleet group by ACL.
   Per-user Git identities and per-repo groups were rejected for this iteration
   and remain the upgrade path if the host becomes multi-tenant.
2. **SSH credentials: agent socket only.** The `user:wsgit:r--` private-key ACL
   is withdrawn. It made every provisioned key readable by any `wsgit` process,
   which is exfiltration rather than authentication. `wsgit` gets connect access
   to the agent socket instead, forwarded only for `fetch`, `push` and
   `ls-remote`. The grant is narrow and revocable; key material never becomes
   `wsgit`-readable.
3. **Host-key trust: persistent.** `UserKnownHostsFile` moves from tmpfs `/run`
   to a `wsgit`-owned `0o700` directory under `/var/lib`. A tmpfs trust store
   resets on every reboot, so the first post-reboot fetch re-accepts any host
   key. That MITM window did not exist in the previous model.

Two further controls were added without a fork: the child `HOME` is overridden
unconditionally after the environment allowlist filter, and a pre-exec
ownership/ACL failure aborts with exit 3 instead of being logged and ignored.

The environment allowlist was verified to already neutralise loader injection:
`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH` and `XDG_CONFIG_HOME` never reach real
Git. No new control is needed there.

## Rationale

- A compromised Git can no longer write policy files. This closes the hook
  tampering and deployment escalation path (F10).
- Adding `cap_setuid` does not worsen the guard's trust class, because
  `cap_chown` and `cap_fowner` already make it root-equivalent (F1).
- The blast radius of a Git bug becomes Git state plus the ACL'd worktree,
  instead of the whole filesystem.
- A direct real-world precedent exists and documents the pitfalls (F8).

## Rejected options

| Option | Reason |
|--------|--------|
| A: drop the bounding set only | Git keeps `CAP_DAC_OVERRIDE`; policy integrity unchanged |
| A+: Landlock plus ambient caps | `no_new_privs` defeats file-cap delivery (F4); Landlock ABI unverified; `.git` stays writable, so policy integrity still fails (F10) |
| B2: root daemon spawns `wsgit` | Moves attack surface into a root socket service; larger; kept as future hardening |
| Idmapped mounts | Requires `CAP_SYS_ADMIN` in the initial user namespace (F6) |
| AppArmor profile | Confinement is partly advisory with `CAP_DAC_OVERRIDE`; root-managed; transition blocked by `no_new_privs` (F7) |
| Interim `chattr +i` on policy files | Explicitly rejected by the operator. Deliver the final solution, not a partial hardening step |

## Consequences

Positive:
- Policy files survive a full Git compromise.
- Real Git and all its children run with an empty capability set.
- The SSH agent socket moves into a `wsgit`-owned runtime directory, so the
  agent can no longer reach it. This removes a documented residual.
- No provisioned private key is readable by `wsgit` (amendment decision 2).
- Host-key pinning survives reboot (amendment decision 3).

Negative and accepted:
- `wsgit` owns refs and objects, so a compromised Git can still rewrite
  history. The guard remains the command gate.
- POSIX ACLs add a failure mode. A file created with mode `600` collapses the
  mask and removes `wsgit` access. An operator repair path is required.
- **One shared uid means no per-repository or per-user confidentiality of Git
  mutable state.** Any `wsgit` process can read any repository's index, objects
  and logs. Accepted for a single-operator host (amendment decision 1).
- **The agent's global git config no longer applies.** Aliases, `insteadOf`,
  credential helpers, global excludes and global `core.hooksPath` are not
  inherited by real Git. Only guard-injected settings survive. This is a
  functional loss and a security gain: an agent-controlled global hook path can
  no longer influence Git.
- A default ACL is a permanent grant. Files created later in a granted directory
  inherit `wsgit` access. Bounded by limiting default ACLs to the worktree root
  and the git dir.
- Migration touches every existing repository and must be idempotent and
  reversible.

Superseded by the amendment: the earlier consequence "a compromised `wsgit`
process can read every provisioned SSH key" no longer holds. Key ACLs are
withdrawn.

## Acceptance

Gates G1 through G7 in the research document, plus G8 as an informational
probe, plus G9 through G16 covering the attack surface register. Every gate
runs in a disposable QEMU guest. The host is not changed until the operator
reviews the evidence and runs the deployment.

S16 (`git maintenance` exec `EPERM`) is an open item. It shall be diagnosed with
a guest probe before adoption, not assumed benign.

## Rollback

The installer keeps the previous delivery mode. Rollback restores the file
capability on `sealed/git`, restores root ownership of mutable Git state, and
removes the `wsgit` ACL entries. The `wsgit` account may remain provisioned.
