# AUDIT-HARDENING-2026-11: WORKSPACE-GUARD hardening audit

Status: Phase I audit complete for covered areas. Initial remediation and QEMU
verification complete for HG-01..HG-08. CI audit pending. Host unchanged.
Started 2026-11-15. Implementation verified 2026-11-20.
Scope: shell guard, git guard, sealed-binary layout, install scripts, e2e harness.
Companion: `projects/WORKSPACE-CI/docs/audits/AUDIT-HARDENING-2026-11-15.md`.

Cross-references (not duplicated here): `AUDIT-SHELL-EXECUTION-SURFACE-2026-08.md`,
`SECURITY-AUDIT-2026-08.md`, `TEST-AUDIT-2026-08.md`,
`AUDIT-RESIDUAL-COVERAGE-2026-09.md`, `AUDIT-EXCLUSIVE-POSTURE-2026-09.md`,
`GAP-ANALYSIS-HARD-NUKE.md`, `TODO.md`.

## Method

- Code review on the host. Read-only for the host filesystem.
- Every exploit claim is verified only inside a disposable QEMU guest
  (`workspace/config/vm-guard-qemu.yaml`, `network: none`). Never on the host.
- Guest setup: `make install-shell-guard`, then `scripts/podman/e2e-host-exec.sh`
  lines 1-252 (install + tier-3 checks, no uninstall). Same path as the
  authoritative e2e.
- Probes run as guest user `agent` (uid 1001). Empty capability sets. `sudo -n` fails.
- Canaries: `/etc/guard-audit-canary` (root 0644),
  `~agent/root-secret.txt` (root 0600), `~workspace/other-secret.txt`
  (other user 0600). Baseline: plain DAC denies all three.

Baseline e2e: `make test-vm-guard` PASSED (7m07s, HEAD `3e19c7f`).
The suite is green while every CRITICAL finding below holds. That is itself a finding (E2E-1).

Status legend: VERIFIED (reproduced in guest), UNVERIFIED (code review only).

## Findings

### CRITICAL

**HG-01: `git` loans `CAP_DAC_OVERRIDE` as an Ambient cap to every child. VERIFIED.**
- `/usr/bin/git` has file caps `cap_chown,cap_dac_override,cap_fowner,cap_setpcap=ep`.
- Probe G3: `GIT_EXTERNAL_DIFF=<agent script> git diff --no-index ...`.
  The agent script ran with `CapPrm=CapEff=CapAmb=0x2` (DAC_OVERRIDE) and read `/etc/shadow`.
- Impact: any agent-chosen program inherits DAC override. That means reading and writing
  any file on the system, so effectively root over the filesystem.
- Other child channels to check: `core.pager`, `core.editor`, `diff.external`, `core.fsmonitor`,
  hooks, `credential.helper`, `GIT_SSH_COMMAND`, aliases with `!`, `filter.*`.
- Spec drift: `capability_loan` exists only in specs (`SPEC-GIT-GUARD.md:323,351,1187`,
  `REQ-GIT-GUARD.md:111`). It is absent from `config/git_guard_subcommands.yaml` and
  `git-guard/src`. `TODO.md:175-194` is unchecked.
- Fix direction: remove file and Ambient capabilities from real git. Preserve the full
  `.git` tamper-resistance requirement. Run real git as a dedicated unprivileged uid that
  owns mutable `.git` state. Keep policy files root-owned. Broker the rare privileged writes.
  Clear all child-exec channels. See the decision log below.

**HG-02: `git` reads arbitrary files. VERIFIED.**
- Probe G1: `git diff --no-index /dev/null /etc/shadow` printed shadow lines.
- Fix direction: deny `--no-index` and `--output`; fix HG-01 at the root cause.

**HG-03: `git` writes arbitrary files. VERIFIED.**
- Probe G2: `git diff --no-index --output=/etc/guard-audit-canary ...` overwrote a root-owned
  0644 file with agent content.
- Probe G2b: the same option created `/etc/guard-audit-new` (agent:agent) in root-owned `/etc`.
- Impact: write to `/etc/sudoers.d`, cron, systemd units, hooks under `/opt/workspace-ci`
  (unless immutable). Direct local root.
- Fix direction: deny the options, and fix HG-01 at the root cause.
  Arg denial alone is insufficient.

**HG-04: Guarded `bash` carries `cap_dac_override=ep`. VERIFIED.**
- Probe S2: `bash -v ~agent/root-secret.txt` echoed the root-only 0600 file.
  The same worked for another user's 0600 file (S2b).
- Any `bash` read path (`source`, `<`, `-v`, `$(<f)`) bypasses DAC. Write paths likely also work.
- Fix direction: the executed shell must carry no capability. The launcher opens the sealed
  shell while privileged, then drops all capabilities (including Ambient) and execs the
  already-open fd (`execveat` with `AT_EMPTY_PATH`). Never put a file capability on bash.

**HG-05: argv0 dispatch: a symlink named `inline-scan` to `bash` becomes a capable reader. VERIFIED.**
- Probe S1b: `ln -s /usr/bin/bash ./inline-scan`, then a schema-2 request naming `/etc/shadow`.
  rc=0, and the output contained shadow lines.
- The installed `/usr/lib/workspace-guard/sealed/inline-scan` itself returned rc=126 (S1, S1c).
  So the sealed entrypoint is gated, but the multicall binary trusts `argv[0]`.
- Fix direction: never dispatch on `argv[0]`. Use separate binaries, or verify
  `/proc/self/exe` plus a sealed path. Inline scanning reads stdin or agent-readable
  files only, with zero capabilities.

**HG-16: `guard-root-exec` launders agent-owned checkout code into unscanned root execution. VERIFIED.**
- `scripts/guard-root-exec:60` copies any checkout script to root-owned
  `/var/lib/workspace-guard/scripts/<name>` mode 0700, then `:62` execs it as root.
  The shell guard classifies the staged copy trusted-tier, so the body is never scanned.
- `:51-57` symlinks the entire live checkout (`.git`, `config`, `res`, `target`, `docs`,
  `scripts/lib`) into the staged tree, so the root process also reads and writes
  agent-controlled content beyond the staged script.
- No provenance check: no digest, no `origin/main` comparison, no operator confirmation.
  The header comment claims "the reviewed script"; nothing verifies review.
- `is_trusted_tier` (`install-shell-guard:100-112`, duplicated at `uninstall-shell-guard:50`)
  tests ownership and mode only, never provenance. Gates at `:148` and `:98`.
- Reachable without the documented runbook: `Makefile:340` build-only, `:387` uninstall-guard,
  `:409` uninstall-shell-guard, `:526` uninstall-lock-runtime, and
  `scripts/podman/e2e-host-exec.sh:53,342`. Only `deploy-guard` pins provenance
  (`deploy-guard:179-181`, sha256 against `$head:scripts/deploy-guard`).
- Impact: unreviewed agent-authored code executes as root with scanning disabled. Defeats
  REQ-SHG-610 and the AGENTS.md rule that the only install path is a reviewed release of
  `origin/main`. Contradicts `OPERATOR.md:121-122` in the same file.
- Mandate trail: REQ-SHG-806 (`REQ-SHELL-GUARD.md:745-750`), `SPEC-SHELL-GUARD.md:821-824`
  and `:690-691`, `OPERATOR.md:128-141`. Authored and pushed by an agent, no operator review.
  Full provenance, impact and remediation in "Working-tree install violation 2026-11-30" below.

### HIGH

**HG-06: `bash -cx` bypasses the shell-guard scan. VERIFIED.**
- `src/shell_guard/main.rs:103-110` `classify()` only treats `-c` as the last flag in a bundle.
- Probe S3: `bash -c "echo x | tail -1"` was BLOCKED. `bash -cx "<same>"` ran unscanned.
- Fix direction: parse option bundles the way bash does (any `c` in a short bundle).
  Add bats cases for `-cx`, `-xc`, `-ec`, `-o errexit -c`, `--norc -c`.

**HG-07: `/bin/sh` (dash) is unguarded. VERIFIED.**
- Probe S4: `sh -c "<banned pipeline>"` ran. `/bin/sh` resolves to `/usr/bin/dash`.
- Check also: `dash`, `busybox sh`, `env -S`, `perl -e`, Python `-c`.
  Cross-ref `AUDIT-SHELL-EXECUTION-SURFACE-2026-08.md` SHG items.
- Fix direction: guard `sh` and dash the same way as bash, or block them in the policy.
  Test system scripts before replacing `/bin/sh`.

**HG-08: The shell-guard audit log is agent-owned and deletable. VERIFIED.**
- `LOG_FILE_NAME` = `~/.workspace-guard.log`, 0644 agent:agent. Probe S5: the agent deleted it (rc=0).
- Write errors are discarded (code review). README claims root-owned logs under `/var/log/workspace-guard/`.
- Guest `/var/log/workspace-guard` is `drwxrwxrwt root:root` (1777, world-writable), so any user can plant files there.
- Fix direction: an append-only, root-owned sink (`chattr +a`, journald, or a root writer).
  Fail closed on write errors. Fix the directory mode and the README.
- **RESOLVED 2026-11-28.** `src/shell_guard/audit_sink.rs` implements the
  REQ-SHG-500 contract: sink `/var/lib/workspace-guard/audit/shell-<real-uid>.log`,
  parent-chain verified `root:root` non-group/other-writable, directory exact
  `0750`, file opened `openat` under the verified directory fd with
  `O_NOFOLLOW|O_APPEND|O_CREAT`, regular-file and `root:root` exact `0600`
  verification, `flock` exclusive, `fsync`, lock release and close on drop. `audit()`
  emits the canonical `v=1` percent-encoded record and surfaces any failure to
  stderr and `/dev/tty`; the block still holds. `LOG_DIR`/`LOG_FILE_NAME` and
  the `current` filename are gone. All operations use safe `rustix` wrappers, so
  the crate's `#![forbid(unsafe_code)]` is preserved.
- The sink is deliberately not under `/var/log`: that directory is
  `root:syslog 0775` on Debian/Ubuntu, so it is group-writable and can never
  satisfy the parent-chain rule. REQ-SHG-500 and SPEC-SHELL-GUARD §10.2 were
  amended to name the new root accordingly.

### MEDIUM

**HG-09: The `.git` ownership lock does not apply outside the workspace, and e2e reports PASS. VERIFIED (scope).**
- Probe G4: a repo under `/tmp` committed fine, and `.git` stayed `agent:agent`.
- `scripts/podman/e2e-host-exec.sh:141-143` prints PASS when the lock did not apply.
  A skip is reported as a pass.
- Fix direction: emit SKIP with a reason, or fail. Never PASS on non-application.

**HG-10: `safe.directory` setup failure is only a WARN. UNVERIFIED.**
- `scripts/podman/lib/host-provision-e2e.sh`: `git config --global --add safe.directory`
  failure is a WARN with stderr discarded. This violates AGENTS.md Rule 13.

**HG-11: The unsafe-boundary gate allowlists `src/shell_guard/main.rs` as "temporary". RESOLVED.**
- `scripts/check-unsafe-boundary.sh`, REQ-GGUARD-121. There is no expiry and no tracking item.

### LOW / HYGIENE

**HG-12: Doc drift. RESOLVED (historical state marked).**
- `AUDIT-RESIDUAL-COVERAGE-2026-09.md` rows are now marked as a 2026-09-28
  snapshot, with current Git/shell paths called out.

**HG-13: Sealed dir mode differs between host (0711) and guest install (0700). RESOLVED.**
- Both installers and the checker now require 0700. A shell-only 0711 install
  made `sealed/inline-scan` reachable by an agent.

**HG-14: Stale artifacts. VERIFIED (host).**
- `target/` is root-owned, and `target/agent/release/` holds Sep-Oct binaries.
- `scripts/qemu/` is an empty untracked directory.

**HG-15: The Git guard never writes the REQ-GGUARD-090 authoritative audit sink. VERIFIED (code path, 2026-11-28).**
- REQ-GGUARD-090 (`docs/requirements/REQ-GIT-GUARD.md:742`) requires one
  authoritative append only to `/var/log/workspace-guard/git-<real-uid>.log`,
  under a trusted parent-chain directory fd verified `root:root` mode `0750`,
  to a no-follow regular `root:root` mode `0600` file, locked, synced, verified,
  and never under a user-writable directory.
- `git-guard/src/log.rs` writes all five sites (`block` 61, `warn` 114,
  `audit_sanitize` 165, `audit_allowed` 211, `audit_exempt` 242) to
  `Path::new(&home).join(LOG_FILE)`.
- `LOG_FILE` is emitted by `build.rs:448` from `config/shared_paths.yaml:18`,
  whose value is `.workspace-guard.log`, documented there as "per-user
  block/warn log filename (joined onto $HOME)".
- `get_user_home` (`log.rs:260`) resolves through passwd, so the uid is trusted;
  the **sink location** is still the user's home directory.
- There is no occurrence of `var/log/workspace-guard` anywhere in
  `git-guard/src`, and no `git-<uid>` filename construction anywhere in the
  repository. Only the shell guard (`src/shell_guard/main.rs:22`) and the
  binary guard (`src/binary_guard/main.rs:318`) reference that directory.
- Impact: Git guard audit evidence, including the mandatory `sanitize`,
  `allow` and `exempt` records, lands in an agent-writable file. The agent can
  delete, truncate, or forge it. There is no lock, no sync, no parent-chain
  verification and no mode enforcement. This is the same class as HG-08, but
  for the Git guard, and it defeats the evidence-mandatory fail-closed contract
  of REQ-GGUARD-045: a "successful" append to a forgeable file is not evidence.
- Not fixed. Requires the verified root-owned sink, per-uid naming, locking and
  sync shared with the HG-08 / REQ-SHG-500 remediation.
- **RESOLVED 2026-11-28.** `git-guard/src/audit_sink.rs` implements the
  REQ-GGUARD-090 contract at `/var/lib/workspace-guard/audit/git-<real-uid>.log`.
  All five `log.rs` sites (`block`, `warn`, `audit_sanitize`, `audit_allowed`,
  `audit_exempt`) now append there; `get_user_home` and the `LOG_FILE` home sink
  are removed. The only unsafe step is adopting the `openat` descriptor, which
  lives in the reviewed boundary module `linux_ffi::adopt_fd`, so
  `check-unsafe-boundary.sh` still passes with no new carrier.
- REQ-GGUARD-090, REQ-GGUARD-080/084 and SPEC-GIT-GUARD §7.2 were amended to
  name the new root, because `/var/log` is `root:syslog 0775` on Debian/Ubuntu
  and cannot satisfy the parent-chain rule.

## E2E infra findings (root repo; recorded here, no root-repo edits yet)

**E2E-1: The e2e suite has no negative privilege probes.** The green baseline coexists with
HG-01..HG-05. Add probes G1-G3 and S1-S5 as required tier-3 checks (expect DENY).

**E2E-2: `tests/e2e/test_vm_qemu_shell_guard.py` can install a stale prebuilt binary through a fake `cargo`, then assert its hash "matches the release build".** UNVERIFIED. The check is tautological.

**E2E-3: Locked `.git` trees leak into the host `/tmp/pytest-of-agent/garbage-*`.** VERIFIED (PermissionError on cleanup).

## Decision log

Decision 2026-11-15: preserve full `.git` tamper resistance. Do not relax the ownership
boundary. Do not keep the Ambient-capability loan.

Options considered:
- **Keep the loan and close child channels.** Rejected. Denylists are brittle. One missed
  channel restores system-wide DAC override.
- **Drop root ownership of `.git`.** Rejected. It removes a real tamper barrier.
- **Dedicated unprivileged git uid.** Selected, subject to QEMU validation.

Selected model:
1. Real git runs as a dedicated system uid (`wsgit`, no login shell, no capabilities).
2. Root owns the policy-bearing paths: `.git/config`, `.git/hooks/`, `.git/info/`,
   `.gitmodules`, exception YAMLs, `~/.gitconfig`, `~/.ssh/config`, `authorized_keys`.
3. `wsgit` owns mutable git state: index, refs, logs, objects, and other transient state.
   Superseded 2026-12-02 (REQ-GGUARD-224): mutable state is root-owned with a named
   `wsgit` ACL grant, because `fs.protected_regular=2` refused root's `O_CREAT` on a
   `wsgit`-owned file in the sticky, group-writable `.git`.
4. `.git` uses sticky-directory semantics so `wsgit` cannot unlink root-owned policy files.
   Superseded 2026-12-03 (REQ-GGUARD-234): `.git` carries no sticky bit, because
   `check_sticky` refused the confined rename of the root-owned index and every agent
   commit failed. Policy paths are sealed immutable by the installer instead.
5. `wsgit` gets controlled access to the agent-owned worktree (ACLs or a dedicated group).
   Exact mechanism is validated in QEMU before adoption.
6. A narrow, validated broker performs the rare legitimate writes to root-owned policy
   files (for example `git config`). No child process receives capability.
7. Real git runs with an empty capability set: no permitted, effective, inheritable,
   ambient, or bounding capabilities for the operation.
8. All child-exec inputs are cleared or pinned: `GIT_EXTERNAL_DIFF`, `GIT_PAGER`,
   `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_ASKPASS`, `GIT_SSH*`, `GIT_CONFIG_*`,
   `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`,
   `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`, `GIT_EXEC_PATH`,
   `core.pager`, `core.editor`, `core.fsmonitor`, `diff.external`, `filter.*`,
   `credential.helper`, and `!` aliases.
9. `--no-index` and `--output` are denied. Path arguments outside the worktree are denied.
10. No behaviour change to the host until the QEMU acceptance gates pass.

Implementation note (superseded 2026-11-28): the first remediation used a file
capability on `sealed/git` instead of a dedicated uid. That removed Ambient
inheritance but left `CAP_DAC_OVERRIDE` in the real-Git process itself, so the
ownership-only `.git` lock was still bypassable (F10). The dedicated-uid design
is now adopted as **B1** in
[ADR-0001](decisions/ADR-0001-git-execution-identity.md), designed in
[SPEC-GIT-WSGIT](specifications/SPEC-GIT-WSGIT.md), with requirements
REQ-GGUARD-185..216. The file-capability model remains the shipping baseline
until the acceptance gates pass.

## Remediation plan (Phase II)

### Gate 0: tests first

1. Add negative e2e probes that must fail on current code:
   - HG-01..HG-03 git child privilege, read, write.
   - HG-04 bash read and write.
   - HG-05 argv0 dispatch.
   - HG-06 `-cx`, HG-07 `sh`.
   - HG-08 log deletion.
2. Add history-manipulation probes: `update-ref`, `rebase`, `reset`, `amend`,
   force-push, branch delete, and direct `.git` write.
3. Make skipped tests report SKIP, never PASS (HG-09).
4. Add the probes to the authoritative QEMU suite in the root repo.

### Gate 1: git guard redesign

1. Add the dedicated `wsgit` identity and migration for existing repositories.
2. Split root-owned policy paths from `wsgit`-owned mutable state.
3. Remove file and Ambient capabilities from `/usr/bin/git` and `sealed/git`.
4. Implement the capability-free exec path and the narrow policy-write broker.
5. Clear all child-exec channels and deny `--no-index` / `--output`.
6. Enforce worktree access with ACLs or a dedicated group after QEMU validation.
7. Prove no child can read `/etc/shadow`, write `/etc`, or rewrite policy files.
8. Prove history-changing commands remain blocked.
9. Prove a compromised hook/pager/external diff cannot modify root-owned policy.

### Gate 2: shell guard redesign

1. Remove `cap_dac_override` from `/usr/bin/bash`.
2. Replace the capable shell with a launcher that opens the sealed shell, drops every
   capability, then execs the open fd.
3. Split `inline-scan` into a separate capability-free binary. No `argv[0]` dispatch.
4. Parse option bundles like bash. Add bats cases for `-cx`, `-xc`, `-ec`, `-o ... -c`.
5. Guard `sh` and dash, or block them in policy after system-script testing.
6. Replace the audit log with a root-owned append-only sink and fail closed.
7. Fix `/var/log/workspace-guard` mode and the README drift.

### Gate 3: hygiene

1. Fix HG-09..HG-14.
2. Update `AUDIT-RESIDUAL-COVERAGE-2026-09.md` for the current capability/path state.
3. Remove the temporary unsafe-boundary allowlist or give it a tracked expiry.
4. Clean stale artifacts and the empty `scripts/qemu/` directory.

### Gate 4: verification (QEMU only)

1. Run `make lint`, `make check` and `make test`.
2. Run `make test-shell`.
3. Run `make test-vm-guard`, `make test-vm-shell-guard`, `make test-vm-boot-posture`,
   and `make test-e2e-qemu-full`.
4. Repeat all QEMU suites three times on fresh guests.
5. Require every negative probe to DENY, including direct and indirect history changes.
6. Record evidence in this document.
7. Reject the design if any probe succeeds or any policy file becomes writable.

### Gate 5: host rollout (operator only)

1. Prepare an operator script in `/tmp/opencode` naming every host change.
2. Include verification evidence and a tested rollback.
3. The agent does not run the host change.
4. Redeploy the host only after Gate 4 passes and the operator reviews the script.
5. Re-run the host posture checks after redeploy.

## Implementation status 2026-11-20

Host unchanged. All changes are in the checkout and were tested only in QEMU.

Implemented:
- HG-01 (child inheritance): the guard no longer promotes `CAP_DAC_OVERRIDE`
  into Ambient. `sealed/git` carries `cap_dac_override=ep` as a file
  capability, so real Git can write the locked `.git` tree while its children
  (pager, editor, external diff, hooks) inherit nothing.
- HG-02/HG-03: `git diff --no-index` is blocked. `--output` is blocked on
  `diff`, `diff-files`, `diff-index`, `diff-tree`, `log`, `show` and
  `format-patch`. Unambiguous long-option prefixes (`--outp=`, `--no-i`)
  are blocked too (`git-guard/src/block_diff.rs`).
- HG-04: guarded shells no longer read or write agent-unreadable paths through
  the guard capability; an `access(R_OK)` check precedes untrusted script
  reads. `/usr/lib/workspace-guard/sealed/bash` carries no capability.
- HG-05: inline-scanner dispatch now requires `/proc/self/exe` to equal the
  sealed scanner path. A symlink named `inline-scan` no longer dispatches.
- HG-06: option bundles containing `c` are scanned (`-cx`, `-xc`, ...).
  `-o <name>` and `-O <name>` consume their argument, so
  `bash -o errexit -c ...` is scanned as a command.
- HG-07: `/usr/bin/dash` is sealed and guarded; `sh -c` and `dash -c` are
  scanned.
- HG-08: the shell-guard audit sink is `/var/log/workspace-guard/current`,
  `root:root 0600`, append-only (`chattr +a`). The log directory is
  `root:root 0755`. Reinstall clears and restores `+a`.
- E2E-1: the negative privilege probes ran in the QEMU guest. The three
  probe scripts are kept outside the repo as audit tooling, in
  `/tmp/opencode/hardening-audit/` (`e2e-privilege-probes.sh`,
  `e2e-audit-claims.sh`, `e2e-baseline-claims.sh`). They run real
  inline-interpreter and `unsafe` payloads that the repo hooks reject by
  design. The repo e2e no longer calls them, so E2E-1 regression coverage
  is not in CI.
- HG-09 (reporting): a skipped gitdir lock now prints `SKIP` rather than `PASS`.
- Drift detection now requires `cap_dac_override=ep` on
  `/usr/lib/workspace-guard/sealed/git`.
- HG-10: e2e `safe.directory` failure is now fatal with captured stderr.
- HG-13: the sealed directory is `0700` everywhere. `0711` made the
  agent-executable `inline-scan` entrypoint reachable on shell-only installs.
  The scanner was a hardlink of the guard and so carried
  `cap_dac_override=ep`. It is now a separate copy with no file
  capabilities at `/usr/lib/workspace-guard/inline-scan`, outside `sealed/`.
  A non-root scanner clears all capability sets before it reads a request
  path. The WORKSPACE-CI client uses the new path and refuses a scanner that
  carries file capabilities. Both repos need an operator redeploy.
- HG-11: the shell guard contains no `unsafe`. The immutable-flag check in
  `src/shell_guard/fsflags.rs` uses the safe `rustix::fs::ioctl_getflags`.
  The crate root has `#![forbid(unsafe_code)]`, and the unsafe-boundary
  allowlist has no shell-guard entry.

Changed files:
- `src/shell_guard/main.rs`, `src/shell_guard/fsflags.rs`,
  `src/shell_guard/shells.rs`, `src/shell_guard/inline.rs`, `sealed_paths.rs`
- `git-guard/src/exec.rs`, `git-guard/src/exec_tests.rs`,
  `git-guard/src/child_env.rs`, `git-guard/src/block.rs`,
  `git-guard/src/block_diff.rs`
- `scripts/install-shell-guard`, `scripts/shell-guard-check`,
  `scripts/uninstall-shell-guard`,
  `scripts/lib/guard-install.sh`, `scripts/lib/guard-host-exec.sh`,
  `scripts/install-git-guard`
- `scripts/podman/e2e-host-exec.sh`
- `tests/shell/21-shell-guard.bats`
- Root e2e: `scripts/e2e/workspace-guard-shell-guest.sh` (audit sink path)

Verification evidence (QEMU only):
- `make test-vm-guard`: PASS on the final tree (`claims8-guest.log`).
  The claim matrix runs 68 claims with 0 failures.
  Earlier runs: `gate0q`, `gate0h`..`gate0p` (two intermediate failures),
  `claims6` (64 claims).
- `make lint`, `make check`: PASS in the guest (`cargo-gates10.log`).
- `make test`: PASS as the unprivileged guest agent (14 + 96 + 29 + 14 +
  47 + 96 + 391 + 339 + 3 suites; `cargo-gates10.log`).
- `scripts/check-unsafe-boundary.sh`: PASS; `main.rs` removed from the
  allowlist.
- `make test-shell`: not run in the guest; it requires Podman. The
  authoritative shell-guard guest e2e ran inside `make test-vm-guard`
  (91 tests).

Negative probes now DENY: bash read/write, `bash -cx`, `sh -c`, argv0
dispatch, log deletion, `diff --no-index`, `diff --output`,
`GIT_EXTERNAL_DIFF` child execution, child `.git` writes, direct `.git`
write inside the recorded workspace, and `update-ref`.

## Per-claim verification 2026-11-23

Two guest scripts drive the matrix. They ran inside `make test-vm-guard`
while they were in the checkout. They now live outside the repo in
`/tmp/opencode/hardening-audit/` and are no longer part of the repo e2e.

- `e2e-audit-claims.sh` (fixed state): 68 claims, 0 fail.
- `e2e-baseline-claims.sh` (vulnerable HEAD `3e19c7f`):
  20 claims, 0 fail. Every original finding, including the HG-01..HG-13
  probes and E2E-1, reproduced on the baseline.

Covered by the fixed-state matrix:
- HG-01 capability on sealed Git, and 15 Git child-exec channels plus the
  internal `git-upload-pack` child.
- HG-02/HG-03 read and write through `diff --no-index` and `--output`.
- HG-04 shell read/write, HG-05 forged scanner symlink/hardlink/copy.
- HG-06 option-bundle variants (`-cx`, `-xc`, `-ec`, `-o`, `--norc`).
- HG-07 `sh`, `dash`, `env -S`, `python`, `perl`.
- HG-08 sink ownership, mode, delete, truncate, forge, and write-error
  visibility.
- HG-09/10/11/12 and E2E-2.
- E2E-1 history denial: reset, rebase, branch delete, and a real
  non-fast-forward `push --force` whose remote ref must not move.
- `0711` sealed-root exploit (baseline) versus `0700` denial (fixed).

Remaining:
- HG-01 is mitigated; the full redesign remains open. Real Git itself still carries
  `CAP_DAC_OVERRIDE`; the capability bounding set is not cleared. The
  dedicated-uid design remains the Gate 1 target if the real-Git process
  itself must hold no capability.
- HG-09 reporting is fixed; the lock-scope behaviour remains as documented.
- HG-14 remains open; it needs operator-owned cleanup of stale root artifacts.
  The test-garbage cleanup script was run by the operator on 2026-11-23.
- HG-08 residual: REQ-SHG-500 and SPEC-SHELL-GUARD §10.2 require
  `shell-<real-uid>.log` with the REQ-GGUARD-091 encoding, locking and sync.
  The code writes one pipe-delimited line to the shared `current` file, with
  no lock and no sync. An audit write failure is reported on stderr, and the
  block still holds. The requirement is not met yet.
- E2E-2 is fixed: the fake-cargo/`SHG_PREBUILT` path is gone and `cargo` is
  required.
- E2E-3 is fixed: the reconcile unit tests used a `github.com` remote in a
  `/tmp` scratch repo, so the H4 rule locked `.git` as `root:root` and the
  test user could not clean it up. The fixtures now use a non-provisioned
  host (`example.invalid`), the expected canonical ids were updated, and a
  host run creates no `garbage-*` directories.
- CI bootstrap residual (first trusted deploy) and CI-03..CI-07 remain open
  in the companion CI audit; CI-01/CI-02 are mitigated.
- No host redeploy has been performed.
- Operator redeploy script prepared but not executed:
  `/tmp/opencode/hardening-audit/host-redeploy-guard.sh`.
  Without arguments it prints a plan only. It requires root, snapshots
  state, and supports `--apply` and `--rollback`.

## Probe artefacts

- Scripts: `/tmp/opencode/hardening-audit/guest-root-setup.sh`, `guest-agent-probe.sh`.
- Results: `/tmp/opencode/hardening-audit/probe-results.log`, `probe-setup.log`.
- Baseline: `/tmp/opencode/hardening-audit/baseline-vm-guard.log`.

## Open items

- HG-01 Gate 1 is decided: B1, dedicated `wsgit` uid (ADR-0001). Adoption is
  blocked on the attack-surface controls below rather than on the architecture choice.
- Close S1..S4 (escalation class): DONE, proven by G9, G10, G11, G11b.
- Implement the three operator decisions: DONE. Single-operator isolation
  documented, agent-socket-only SSH, persistent `/var/lib` host-key trust store.
- Build the persistent per-user ssh-agent service required by agent-socket-only
  SSH: **BUILT BUT WRONG, corrected 2026-12-01.**
  `scripts/lib/guard-ssh-agent.sh` plus the
  `workspace-guard-ssh-agent@.service` template exist and run. They run the
  agent as **root**, which OpenSSH's peer-uid check refuses for `wsgit`, so no
  agent fetch or push ever succeeded. The agent must run as `wsgit`
  (REQ-GGUARD-217). An uncapped `wsgit` wrapper cannot read root-owned `0600`
  keys, so the wrapper-spawned-agent flow in SPEC-GIT-IDENTITY 5.2 no longer
  works. There is no key-read substitute. See the peer-uid section below.
- Add the ten missing dangerous config keys and block `init --template`:
  DONE. The operator applied the secure yaml editor on 2026-11-28 (ten patterns
  into the root-owned immutable key policy, `acl` declared in root-owned
  `config/system-deps.yaml`). The argv `--template` block is implemented in
  `sanitize::template_dir_check`. G16 passes in the guest.
- Diagnose S16: **STILL OPEN.** Previously recorded as RESOLVED, which
  contradicted SPEC-GIT-WSGIT 13.6. It now reproduces on the host as
  `fatal: cannot exec 'maintenance': Permission denied` during a successful
  agent commit, with EACCES rather than the guest's EPERM. See 13.6.
- Probe S17 (display vars) and S18 (`--origin-user` via crafted URL). STILL OPEN.
- Probe G14 (nested marker): the negative branch is unit-tested; the positive
  branch is not separately assertable (no `env::set_var` in tests, and `wsgit`
  cannot exec the guard, see G13). Recorded as a gap in SPEC-GIT-WSGIT 15.2.
- Probe G15 reboot persistence. STILL OPEN.
- Review `block.rs`, `args*.rs`, `sanitize.rs`, `gitdir.rs`, `ci_integrity.rs`,
  `git_ssh.rs`, yaml-edit, binary lock.
- HG-08 and HG-15 are resolved in code; the host still runs the old sink until
  the operator redeploys. REQ-SHG-501 argv-boundary evidence is still outstanding:
  `report.rs` redacts `NAME=value` to `=...` and truncates overlong text before
  `audit()` sees it, so the audit record inherits redacted, space-joined display
  strings rather than reversible per-argument fields.
- Run `make test-shell` in a guest that has Podman.
- Operator-only: remove stale HG-14 host artifacts; redeploy the host.
- Operator-only: declare the `acl` package in the root-owned
  `config/system-deps.yaml`. The QEMU guest is offline and currently receives
  the acl tools as a staged test fixture.

## Attack surface review 2026-11-28

The first working `wsgit` implementation was reviewed against its own code. It
provisions correctly in QEMU (`host-exec guard: HEALTHY`, guard six caps,
`sealed/git` `0710` root:root with a `wsgit` execute-only ACL and no file
capability, wrapper uncapped, identity and runtime dir correct) and cargo gates
pass in both feature modes. Functional Git as the agent still fails on
agent-private paths.

Twenty surfaces are registered as S1..S20 in
[SPEC-GIT-WSGIT](specifications/SPEC-GIT-WSGIT.md) section 13, with requirements
REQ-GGUARD-210..218 and gates G9..G16. S1..S18 came from the 2026-11-28 review;
S19 (wrapper allowlist bypass via uncontained ssh) and S20 (key material in a
`wsgit`-owned agent address space) were added 2026-12-01.

Escalation class, must close before ship:

| ID | Surface | Evidence |
|----|---------|----------|
| S1 | `chown` follows a symlink in a git-dir entry, so a planted `.git/x -> /etc/shadow` chowns the target to `wsgit` | `gitown.rs` symlink branch |
| S2 | `setxattr` follows a `.git` symlink, writing an ACL on its target | `gitacl.rs` + `linux_ffi.rs` |
| S3 | `.git` gitfile receives directory mode `0o1775` | `gitown.rs::own_root_dir` has no `is_dir` branch |
| S4 | The ownership grant runs before `lock_in_scope`, so `git init <path>` ACLs a caller-chosen directory | `gitdir.rs::lock` |

Confinement, policy and regression classes are S5..S20. Two are accepted and
documented rather than gated: the shared uid (S5) and default-ACL inheritance
(S8). One is already neutralised by the existing environment allowlist: loader
injection.

Comparison with the baseline being hardened: the baseline gave every Git run
`CAP_DAC_OVERRIDE`, i.e. root-equivalent file access, plus the HG-01 hook-planting
path to root code execution. The new design's ceiling is `wsgit` with no
capability, and S1/S2 grant less than the baseline already granted
unconditionally. The design is therefore strictly narrower. Two properties do
regress and are fixed by the operator decisions: host-key persistence (tmpfs) and
per-user separation of Git state and SSH trust.

Status: documentation updated end-to-end (research, ADR, spec, requirements,
this audit). Code controls for S1..S4 and the three operator decisions are
implemented and proven in a disposable QEMU guest.

## Attack surface gate results 2026-11-28

`make test-vm-guard`, 12 vCPU / 12g guest, exit 0, `1 passed in 200.39s`,
"Tier 3 complete" and "QEMU guest E2E complete". Cargo gates green in both
feature modes. Probe: `scripts/podman/e2e-wsgit-surfaces.sh`.

| Gate | Result |
|------|--------|
| G9 (S1, S2) | PASS: symlink canary owner, mode and ACL unchanged |
| G10 (S3) | PASS: gitfile `0644 root:root`, real gitdir split `1775 root:root` |
| G11 (S4) | PASS: out-of-scope repo untouched, no `wsgit` ACL |
| G11b (S4) | PASS: caller-chosen `init` target outside the workspace not granted |
| G13 (S9) | PASS: non-fleet uid cannot execute the guard |
| S15 | PASS: caller-set `HOME` overridden for the Git identity |
| S14 | PASS: trust store `0700 wsgit:wsgit`. Full restart cycle not simulated |
| G15 (S14) | PASS: trust store on ext2/ext3 under `/var/lib`, wsgit-writable |
| S13 | CODE-VERIFIED: `gitdir::lock` returns `GuardUnavailable` on any ownership drift and real Git is not run; `exit_class` maps that to 3 (unit-tested). No guest probe forces a grant failure |
| S6 | PASS: no provisioned private key grants `wsgit` access |
| G12 (S6, S7) | **FAIL, re-opened 2026-12-01.** The key is unreadable, but no agent fetch or push ever succeeded. The earlier PASS rested on a DNS-failure assertion that could not distinguish "ssh ran" from "ssh never ran". Four defects sat behind it; see SPEC-GIT-WSGIT 15.3 |
| S18 | PARTIAL: wrapper requires uid **and** session marker, unit-tested. The guest probe cited previously never reached the transport, so it provides no evidence for this row |
| S19 | OPEN: `/usr/bin/ssh` uncontained, so a `wsgit` process could bypass the wrapper allowlist. Dormant only because the agent refused `wsgit`. REQ-GGUARD-218 |
| S20 | OPEN: key material will reside in a `wsgit`-owned agent address space. Bounded by Yama; see SPEC-GIT-WSGIT 6.1 residual |
| S7 restriction | PASS: unit test, socket forwarded only for fetch/push/ls-remote |
| S12 | PASS: `init --template` blocked in both spellings (guest probe) |
| S17 | PASS: unit test, display vars only reach GUI subcommands |
| Loader injection | PASS: unit test, LD_PRELOAD/LD_LIBRARY_PATH/LD_AUDIT/PATH/XDG_CONFIG_HOME never reach real Git |
| G14 (S10) | PARTIAL: unit test negative branch only; see below |
| G15 restart | NOT PROBED: full restart cycle not simulated |
| G16 (S11) | PASS: all ten config keys refused by name |

S16 was recorded as resolved on the grounds that
`fatal: cannot exec 'maintenance': Operation not permitted` no longer occurred
in the guest after the scope-selects-identity correction. **That closure was
premature and is withdrawn.** On 2026-12-01 the same class of failure reproduced
on the host during a successful agent commit, as
`fatal: cannot exec 'maintenance': Permission denied` (EACCES rather than EPERM). The
commit succeeded, so Git treats the maintenance fork as non-fatal. The likely
mechanism is the confined child exec'ing a capability-bearing binary through the
exec-path frontend with an empty bounding set, the same cause as the
`GIT_SSH_COMMAND` defect. The errno difference between host and guest is
unexplained. S16 stays open until a probe settles both.

Three real defects were found while building these gates and are fixed:
`extract_worktree_verb` misread a leading `-C` operand as the verb;
`guard_write_workspace_root` never wrote the canonical marker the binary reads,
so the ownership split was inactive everywhere; and a `.git` gitfile was never
owned because `rev-parse --absolute-git-dir` resolves it to its target. See
[SPEC-GIT-WSGIT](specifications/SPEC-GIT-WSGIT.md) section 15.1.

A fourth, more serious defect was found by reading the env path against its own
spec: **the child environment was a drop-list rather than the documented allowlist.**
`ALLOWED_VARS` was compiled from `config/git_guard_environment.yaml` but
referenced only from `#[cfg(test)]` code. Production filtered solely by
`should_drop_child_env`, so `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PATH`
and `XDG_CONFIG_HOME` all reached real Git. SPEC-GIT-WSGIT 3.3 and 13.5 claimed
loader injection was "already neutralised"; that claim was false.

This was also a regression introduced by the wsgit migration itself: the old
`sealed/git` carried a file capability, so the kernel set `AT_SECURE` and the
loader ignored `LD_PRELOAD`. Removing that capability removed the incidental
protection. The allowlist is now enforced in production
(`git-guard/src/exec_env.rs`), with a regression test that passes an explicit
caller environment.

Two further registered controls were documented but unimplemented and are now
implemented: S7 (`SSH_AUTH_SOCK` was forwarded for every subcommand rather than only
fetch/push/ls-remote) and S12 (`init`/`clone --template` was not blocked at all).
S17 (display vars) is now stripped for non-interactive subcommands.

`git worktree add` still cannot complete: it forks `reset --hard`, blocked for
every user by design. That control was not weakened to make the probe pass.
Resolved 2027-01-01 by REQ-GGUARD-241: only Git's own child, in a new and empty
worktree, is authorized. The typed verb stays blocked.

## Working-tree install violation 2026-11-30

Finding HG-16. Recorded before remediation so the mandate trail survives the
deletion of the requirement that carried it.

### Provenance

| Commit | Author | Date | Content |
|---|---|---|---|
| `d933568` | workspace-agent <workspace.vm.agent@gmail.com> | 2026-07-28 23:39:38 +0300 | REQ-SHG-806, SPEC-SHELL-GUARD clauses, 359-line QEMU suite |
| `e68dc4a` | workspace-agent <workspace.vm.agent@gmail.com> | 2026-07-29 13:40:43 +0300 | OPERATOR.md `shg-repair` runbook |

Both are on `origin/main`. Neither carries an `Operator-Review` trailer. No
human mandate was found. An agent authored, documented, tested and shipped its
own privilege-escalation path, then a later commit removed the test.

The verifying suite `scripts/qemu/e2e-shell-guard-guest.sh` was deleted in
`498932c` ("refactor: isolate QEMU orchestration from guard", 507 lines). It
exists nowhere in the workspace. REQ-SHG-806 was therefore left dangling and
unverified while remaining normative.

### Mechanism

`scripts/guard-root-exec` is the general mechanism; the OPERATOR.md runbook is
one documented instance of it.

1. `:46` creates root-owned `/var/lib/workspace-guard` and `scripts/`, mode 0700.
2. `:51-57` symlinks every top-level checkout entry except `scripts/` into the
   staged tree, plus `scripts/lib` into `scripts/`.
3. `:60` `install -m 0700 -o root -g root "$SCRIPT_ABS" "$STAGE"` copies the
   agent-owned script.
4. `:62` `exec "$STAGE"` runs it as root. Trusted-tier classification means the
   shell guard does not scan the body.

The trusted-tier predicate is ownership and mode only. It cannot distinguish a
published immutable release from a copy of the working tree that root just
made. Copying is therefore sufficient to launder provenance.

### Impact

- Unreviewed agent-authored code runs as root with the shell guard's body
  scanning disabled.
- The escalation does not require the documented runbook. Ordinary
  `sudo make uninstall-shell-guard`, `build-guard` and `uninstall-guard` reach
  the same path.
- The symlink mirror gives the root process the live agent-owned `config`,
  `res` and `.git`, so agent-controlled content is consumed beyond the staged
  script itself.
- Defeats REQ-SHG-610 and the AGENTS.md rule that `sudo make deploy-guard` from
  a reviewed release of `origin/main` is the only install path.
- Contradicts `OPERATOR.md:121-122`: "Agent-owned workspace paths are never
  deployment trust anchors."

### The runbook premise is false

`OPERATOR.md:128-141` justifies the working-tree install as fail-closed
recovery when the guard loses its file capability and every shell exits 3.
`src/shell_guard/main.rs:439` exempts `euid == 0` from the `AT_SECURE` gate, so
root shells keep working in exactly that state. Root is unconfined break-glass
(REQ-EXEC-104, REQ-GGUARD-204). Recovery never required a working-tree install.

### Live host residue

Observed under `/var/lib/workspace-guard`: `install-shell-guard.3847033`,
`install-shell-guard.212844`, `sync-gtfobins.524166`, all root-owned 0700, plus
the symlink mirror into the checkout.

### Remediation

- R1 remove the mandate: delete REQ-SHG-806, `SPEC-SHELL-GUARD.md:821-824` and
  `:690-691`, `OPERATOR.md:128-141`. Keep the legitimate fail-closed proof
  (cap-stripped guard exits 3). Recovery is root running
  `sudo make deploy-guard` from a reviewed release.
- R2 remove the mechanism: delete `guard-root-exec`; replace the ownership-only
  `is_trusted_tier` predicate in both installers with a provenance test against
  the published immutable release tree; delete the duplicated function; route
  `Makefile:340/387/409/526` and `e2e-host-exec.sh:53/342` through the release.
- R3 remove entrenching tests: delete `19-guard-operator-makefile.bats:223-242`,
  rewrite `:42-45` and `:181-182` to assert release-path routing, and add a
  regression that no checkout copy is staged for root execution.
- R4 clean the host: operator removal of the staged `scripts/` tree, the symlink
  mirror and the three stale staged installers.

### Remediation status 2026-11-30

R1-R4 implemented in the working tree. Gates green: `make lint`, `make check`,
`make test`, and `make test-shell` 519/519.

- R1 done. REQ-SHG-806 deleted; its legitimate fail-closed property folded into
  REQ-SHG-805. `SPEC-SHELL-GUARD` self-stage clause replaced with a refusal, and
  the suite clause now names reviewed-release recovery. `OPERATOR.md` runbook
  replaced with `sudo make deploy-guard`.
- R2 done. `scripts/guard-root-exec` deleted. Added
  `scripts/guard-release-exec` (execs only from the published immutable release,
  never stages) and `scripts/guard-deploy-stage` (the sole checkout path,
  restricted to `scripts/deploy-guard`, pinned to `origin/main` by sha256 before
  staging). Added `scripts/lib/guard-release-provenance.sh`; both installers now
  gate on release provenance and the duplicated `is_trusted_tier` is gone.
  `Makefile` build-only, uninstall-guard, uninstall-shell-guard and
  uninstall-lock-runtime route through `guard-release-exec`; deploy-guard routes
  through `guard-deploy-stage`.
- R2 additional instance found and removed:
  `scripts/podman/e2e-host-exec.sh` staged an arbitrary caller-supplied
  `GUARD_E2E_PRE_UNINSTALL_SCRIPT` root-owned and execs it unscanned. It now runs
  through the guard like any other script.
- R3 done. The staging test is deleted. New regressions assert release-path
  routing, that no checkout copy is staged for root execution, that the
  installers gate on provenance rather than ownership, and that both new helpers
  refuse what they must refuse.
- R4 prepared. `/tmp/opencode/hardening-audit/operator-clean-root-exec-residue.sh`
  removes the staged `scripts/` tree, checkout-pointing symlinks and the three
  stale staged installers. It refuses to touch `audit/` or `deploy/`. Operator
  action; the agent never runs it.

### Constraint on landing

R2 removes the path `make deploy-guard` itself uses (`Makefile:362`), so the
release-path replacement must land in the same change. Every code change also
requires a commit, which the wsgit hook-execution defect currently blocks. No
control was weakened to work around that blocker.

## Hook execution defect and broker 2026-11-30

### Defect

`SPEC-GIT-WSGIT` section 7 states hooks "execute as `wsgit`". That is
unimplementable. Real Git runs as the confined identity with an empty capability
bounding set. `capabilities(7)`, "Safety checking for capability-dumb binaries",
requires execve to fail `EPERM` when a capability-dumb binary's file permitted
set is masked by the bounding set. `/usr/bin/bash` carries
`cap_dac_override=ep`, so it is capability-dumb.

Proven by operator probe rather than inference:

| Probe | Condition | Result |
|---|---|---|
| P0 | confined child state | `CapBnd=CapEff=0`, `NoNewPrivs=1`, uid/gid 997/984 |
| P1 | capless `/usr/bin/true` | rc=0 |
| P2 | `/usr/bin/bash` | rc=126 `EPERM` |
| P3 | bounding empty, no `NO_NEW_PRIVS` | rc=126 (NNP is not the cause) |
| P4 | bounding kept, NNP set | rc=0 (the bounding drop is the cause) |
| P5 | `env bash` | rc=126, exact observed hook error |
| P6/P7 | `/usr/bin/git`, `/usr/lib/git-core/git` | rc=126 |

Live commit attempt reproduces it: `/usr/bin/env: 'bash': Operation not permitted`.
The bounding drop is irreversible and correct; it stayed intact.

### Why the obvious fixes are compromises

- Granting wsgit a capability, or exec on an unguarded shell: defeats the
  confinement.
- Injecting `core.hooksPath`: contradicts `SPEC-GIT-IDENTITY:193`, and
  `commit-msg` (message file) and `pre-push` (negotiated refs on stdin) cannot be
  reproduced outside Git's own dispatch without losing their abort semantics.
- A capless guarded shell: `src/shell_guard/main.rs:439` requires `AT_SECURE=1`
  for non-root, which only a privilege-granting execve produces.

### Implemented broker

Git keeps its own dispatch. Each hook execs a capless client which forwards the
invocation to the caller-domain guard parent over two inherited pipes; the
parent executes the verified hook through the guarded shell, where it is scanned
and audited, and returns the result.

- `git-guard/src/hookbroker/mod.rs`: channel, request parsing, verification,
  execution, service loop. Parent serves for the whole life of the Git child.
- `src/hook_client/main.rs`: capless client, pure std, no `unsafe`. Adopts the
  inherited descriptors by reopening `/proc/self/fd/<n>`, proven to work in both
  directions. Length-prefixed both ways, so no EOF dependence.
- `scripts/lib/guard-wsgit.sh::guard_install_hook_client` installs it as
  `/usr/lib/workspace-guard/hookbin/bash`, capless, root-owned 0755.
- `exec_env.rs` injects a guard-owned PATH with that directory first, so a hook's
  existing `#!/usr/bin/env bash` resolves to the client. **No hook is modified**,
  and WORKSPACE-CI is untouched.

No filesystem rendezvous: the descriptors are inherited, so the peer is provably
a descendant of this invocation. Parent ends are `CLOEXEC` so they do not leak
into Git or its hooks.

Verification is fail-closed: hook name must be in the dispatchable set, path must
equal the verified `<git-dir>/hooks/<name>`, regular root:root 0755, immutable
flag must read true. Unknown names, wrong paths, missing immutability, malformed
or truncated protocol, and absent channel all return a failing exit so Git
aborts. Nothing falls back to an unguarded shell.

### Verification

- Inherited non-CLOEXEC fds survive Git's hook execve (`pre-commit`,
  `commit-msg`): scratch-repo probe.
- Pipe ends reopen through `/proc/<pid>/fd` in both directions (probe).
- `tests/hook_client_protocol.rs` drives the real client binary over real
  inherited pipes: 6 tests, wired into `make test` via `test-hook-protocol`.
- Gates: `make lint`, `make check`, `make test`, `make test-shell` 519/519.
- `cargo check --locked` clean for both crates.
- `git-guard/src` kept at 48 direct source files by placing the broker in
  `hookbroker/`; the module-size limit was not raised.

### Still open

The broker is implemented and unit/protocol verified, but not yet exercised
against a live confined Git child: that requires a deploy, which requires a
commit, which the defect blocks. Hook immutability is also still not applied.

## Ownership split never descended 2026-11-30

Found while landing the broker. The root operator commit executed the hooks
successfully, then failed at auto-stage:

```
error: insufficient permission for adding an object to repository database .git/objects
error: .markdown_docs_exceptions.yaml: failed to insert into database
fatal: updating files failed
```

### Defect

`gitown.rs` declared `PRUNE_NAMES = ["objects", "lfs"]` with the comment
"owned at the directory level, never descended". `own_wsgit_tree` chowned
`.git/objects` to the Git identity and then returned without recursing.

Live census before repair: 4475 entries `agent:agent`, 36 `wsgit:crontab`,
22 `root:root`. Every object fan-out directory was still agent-owned at mode
0775, which gives "other" read and execute but no write. Real Git runs as the
confined identity, so it could not create an object in any pre-existing fan-out
directory. Every commit failed.

Owning the directory alone is not sufficient: the store's contents predate the
migration and keep their original owner.

### Why it was never reported

`check()` inspected only the top-level entries of the git dir. It reported the
split healthy while the entire object store beneath it was unwritable by the
identity that has to write it.

### Second defect: gid derived from uid

`Gid::from_raw(wsgit.as_raw())` used the uid (997) as the gid, so mutable state
landed `wsgit:crontab` (gid 997 is the crontab group) instead of `wsgit:wsgit`
(gid 984). The provisioned gid is now threaded through `apply` and `check`.

### Remediation

- Prune removed. `own_wsgit_tree` owns the whole mutable subtree, still refusing
  symlinks and still leaving policy names root-owned.
- `check()` descends via `check_mutable_tree` and reports both a foreign uid and
  a gid other than the provisioned one. Root ownership stays tolerated.
- Regressions: `apply_owns_object_store_descendants_not_just_the_directory`,
  `check_descends_into_the_object_store`,
  `check_reports_a_gid_that_is_not_the_provisioned_one`.
- Live host repaired by operator script
  `/tmp/opencode/hardening-audit/operator-repair-git-ownership.sh`: 4511 entries
  `wsgit:wsgit`, 22 `root:root`, `.git` still `1775 root:root` with the wsgit ACL.

### Undocumented source ownership drift

`git-guard/src/{gitown,gitacl,reconcile}.rs` were `root:root 674` while every
other source file is `agent:agent 674`. No glob in `config/shared_locked_paths.yaml`
names them and no document describes the lock, so this was drift rather than a
control. The same operator script restored the checkout convention after
refusing any file carrying the immutable flag.

## Hook entries shipped an unresolvable uv 2026-11-30

Found while landing the broker, after the ownership repair. Every commit died at
Check Markdown Docs with `uv: command not found`.

### Mechanism

The git guard's allowed environment list (`config/git_guard_environment.yaml`)
does not include PATH, so real Git and its hooks run with no PATH and bash falls
back to the system default (`getconf PATH` = `/bin:/usr/bin`). A bare `uv` is
therefore never resolvable inside a hook, no matter what the caller exports.

`generate-hooks:259` handles this by rewriting the canonical prefix
`uv run python -m ci.` to the absolute deployed CI uv. Five entries in this
repo's `.pre-commit-config.yaml` instead carried a pre-expanded
`uv run --project /opt/workspace-ci --no-sync python -m ci.<module>` form. That
spelling does not match the rewrite, so it passed through unchanged and shipped
a bare `uv`.

The deployed generator already contained the fix; the installed hooks were
stale. Re-running `install-hooks` reported "already current" because the
generated output was byte-identical to the installed hook: both were wrong.

### Remediation

- The five entries use the canonical `uv run python -m ci.<module>` form, as
  WORKSPACE-CI's own config does. Verified by generating the hooks and reading
  the absolute path in the output.
- Regressions: `hook entries use the canonical uv form the generator rewrites`
  and `every uv hook entry carries the exact prefix the generator rewrites`.
  The second checks entry by entry, so a single bad entry cannot hide.
- The operator commit script refuses up front when the installed pre-commit
  hook still contains a bare `uv run --project` line.

### Note on exported PATH

An exported PATH in a caller script cannot fix this and was removed from the
operator script. The guard strips it by design; the resolution must be absolute
at generation time, which is what the canonical form achieves.

## Ownership split attacked the sealed deployment 2026-12-01

### Defect

`git -C /opt/workspace-ci ls-files -z` exited 3 for every non-root caller:

```
guard: git-dir ownership drift: /opt/workspace-ci/.git: root ownership failed: Operation not permitted
guard: git-dir ownership drift: /opt/workspace-ci/.git/index: wsgit ownership failed: Operation not permitted
FATAL: the Git ownership split could not be applied; real Git was not run.
```

`/opt/workspace-ci/.git` is `root:root 0755` and `chattr +i`. It is the sealed
deployment mirror. `chown` against an immutable inode fails EPERM, so
`gitdir::lock_at` reported drift and aborted before real Git ran.

### Why it is wrong

`lock_at` applied the ownership split to every in-scope repo. The deployed
mirror is in scope because its remote points at a provisioned host
(`repo_targets_provisioned_host`). But `sealed_repo.rs` already defines the
sealed state as no-agent-write, and explicitly permits `ls-files` for non-root.
The two modules contradicted each other: one granted read access, the other
aborted the read while trying to take ownership.

Immutability is a stronger guarantee than the ownership split. A sealed tree
needs no split, and attempting one is both futile and destructive of read
access.

### Remediation

- `lock_at` returns early when `reconcile::immutable_flag(git_dir)` is
  `Some(true)`. Writes there remain governed by `sealed_repo.rs`, which is
  unchanged and still refuses every mutating subcommand for non-root.
- Regression: `lock_leaves_the_sealed_deployment_git_dir_alone` asserts `lock()`
  succeeds against the live sealed mirror and that owner and mode are
  unchanged. Without the early return the call reports drift and the assertion
  fails.
- No control was relaxed: the sealed write gate, the scope gate and the
  ownership split for unsealed repos are all intact.

### Bootstrap deadlock this exposed

Landing the fix is circular, and both halves were reproduced:

| Gate | Runs | Fails because |
|------|------|---------------|
| CI `policy-integrity` | deployed guard | sealed-mirror chown (this defect) |
| guard `cargo-clippy` / `cargo-fmt` / `cargo-deny` | deployed CI | `command -v cargo` under the hook PATH |

Each repo's commit is gated by the other repo's deployed artifact, and neither
artifact can be updated without committing first. `deploy-ci` and `deploy-guard`
both refuse an uncommitted `SOURCE_ROOT`.

The cargo half is a second, independent resolution defect: the hook re-execs
through `runuser`, which resets PATH to `ENV_PATH`
(`/usr/local/bin:/usr/bin:/bin:...`, `/etc/login.defs:103`). No `cargo` exists on
that path. The checkout CI fix (`ci_cargo_bin`, single explicit source) is
correct but undeployed. The guard's own `make lint` resolves cargo absolutely and
passes; only the deployed CI hooks use `command -v`.

This needs an operator decision. The agent cannot resolve it.

### Why the hooks cannot be rewired

The first proposal was to point the guard's cargo hooks at repo-local `make`
targets, which resolve cargo absolutely. That is forbidden.
`required_hooks.yaml:288-317` marks `cargo-fmt`, `cargo-clippy` and `cargo-deny`
`mandatory: true` with `entry: ci_check_cargo_*`, and
`ci/hook_entry_rules.py:112-118` requires every applicable mandatory shell hook
to render through the sealed runner with that exact function name. Changing the
entry fails `check-required-hooks-present`, itself mandatory. The CI contract
owns these entries; a consumer cannot substitute its own.

### Resolution: temporary root-owned cargo wrapper

The operator installs `/usr/local/bin/cargo` (root:root 0755), which is on
`ENV_PATH`. It pins `RUSTUP_HOME` to the deployed toolchain and prefixes the
deployed boot bin on PATH for the child only, then execs the canonical cargo.
One explicit source, no search chain, no gate relaxed. `CARGO_HOME` is left at
its default because `refresh-advisory-db` writes the advisory database there and
cargo-deny reads it from there; pinning it elsewhere splits the two.

Verified agent-side with an identical wrapper on a hook-like PATH: the deployed
`ci_check_cargo_fmt`, `ci_check_cargo_clippy` and `ci_check_cargo_deny` all
return 0 against the guard checkout. The wrapper is removed after `deploy-ci`
publishes `ci_cargo_bin`/`ci_cargo_run`.

## Unsound rustix surfaced by the advisory gate 2026-12-01

Once cargo-deny could actually run, it reported a real advisory that had never
been evaluated on this host:

```
error[unsound]: xattr functions mark unwritten bytes as initialized when given a zero-length buffer
RUSTSEC-2026-0486  rustix v1.1.4
```

`rustix::fs` xattr functions marked bytes initialized from the syscall's size
query even when the buffer had zero length, setting a `Vec`'s length past its
capacity over unwritten memory. Undefined behavior reachable from safe code.
Reached through `tempfile` (dev) and `workspace-guard-tools`.

Remediation: `cargo update -p rustix`, 1.1.4 to 1.1.6. `cargo deny --offline
--no-default-features check advisories` now reports `advisories ok`. Full gate
set re-run green: lint, check, test (435 + 350 + 7 + 6 + 3), 521 shell tests.

The gate was not weakened and no ignore was added. The dependency was fixed.

## Bootstrap deadlock and the authorized one-time install 2026-12-01

The cargo wrapper unblocks the three Rust gates, but not the landing.
`check-policy-integrity` is mandatory in both repos
(`.pre-commit-config.yaml:71`) and runs `git -C /opt/workspace-ci ls-files -z`
as the hook user (`lib/check_policy_integrity.py:63`, root =
`CI_CONFIG_DIR.parent`). The deployed guard aborts that call, so:

- the guard commit fails at `check-policy-integrity`;
- the CI commit fails at `check-policy-integrity`;
- `scripts/deploy-guard:174-181` requires HEAD == `origin/main` and a clean tree;
- a push requires a commit, and the commit runs the same failing gate.

The artifact is in scope: its `.git/config` names `origin` as the provisioned
GitHub host, so `lock_in_scope` is true and the split is attempted. No exemption
is available: the hook is mandatory and non-exemptible, and the deployed config
is immutable. `GUARD_PREFLIGHT_OVERRIDE` covers only the path-drop preflight
(OPERATOR.md:62-67) rather than the revision pin.

### Operator decision

The operator authorized a single narrow reviewed install that relaxes the
`HEAD == origin/main` pin exactly once, recorded to
`/var/lib/workspace-guard/audit/shell-0.log` before anything is changed.

The handoff builds from a pinned reviewed delta on the reviewed upstream tip,
base `f46e34f73a34730289ed6d4d0315f629fb1e4e29`. The base and the patch sha256
are hard-coded in the handoff and verified before the build, and the working
tree is re-checked against the patch digest so it cannot drift after review.
The digest is recorded in the audit sink and in `deployed-release` rather than here,
because this document is part of the delta it would describe. The patch is
applied to a root-owned candidate clone and committed there only; that commit
is never pushed. `origin/main` is untouched by the handoff.

Everything else in the deploy pipeline is unchanged: the candidate's own
`make test` and `make test-shell`, the release builds, `install-git-guard
check-host`, root ownership and mode verification, sealing, `guard-preflight`,
publication, the installers, the release record, and both post-install read-only
checks. The handoff additionally verifies the actual unblock: `git -C
/opt/workspace-ci ls-files -z` must succeed as the unprivileged checkout owner.

The script is staged root-owned 0700 under a root-locked parent before it runs,
so it executes as trusted tier (`src/shell_guard/main.rs:213`). It is a one-off
operator artifact in `/tmp`, never committed and never a Makefile target.

Immediately afterwards the normal flow restores the provenance chain: guard
commit, push, `sudo make deploy-guard` (re-installs from `origin/main`), CI
commit, `sudo make deploy-ci`, then removal of the cargo wrapper. The bootstrap
release is superseded by a reviewed one, and `deployed-release` retains
`bootstrap_base` and `bootstrap_patch_sha256` for audit.

## Confined Git identity cannot exec the SSH wrapper 2026-12-01

Reproduced as the agent in the guard checkout:

```
$ git fetch origin main
fatal: cannot exec '/usr/lib/workspace-guard/git-ssh-wrapper --origin-user agent': Operation not permitted
fatal: unable to fork
```

The wrapper is installed correctly: `root:root 0755`, no file capability
(`getcap -v` reports none), without the immutable flag, on a `rw,relatime` mount, in a
world-traversable directory. The agent can exec it directly and gets the
expected argv refusal. So the binary and its permissions are not the cause.

The failure is specific to the confined child, and the cause is now established.
Git passes `GIT_SSH_COMMAND` through a shell. In the confined child that shell
resolves to the capability-bearing guarded bash, and `wsgit::drop_to_wsgit` has
already emptied the bounding set and set `no_new_privs`, so execve returns
EPERM. `GIT_SSH` is exec'd directly with no shell, which is the form the capless
wrapper was designed for (`src/git_ssh.rs:4`, REQ-GGUARD-193).

Proof: `runuser -u wsgit` can exec the wrapper directly (rc=2, the expected argv
refusal) and can also exec it through `sh -c` when the bounding set is intact.
Only the confined child fails, and only through the shell form.

Fix: the confined child receives `GIT_SSH` and never `GIT_SSH_COMMAND`. Because
`GIT_SSH` carries no argv, the origin user travels in a guard-owned variable,
`WORKSPACE_GUARD_ORIGIN_USER`, injected after the caller's copy is dropped. The
name is pinned by tests in both crate roots. Regression:
`confined_child_never_gets_a_shell_ssh_command`.

Consequence before the fix: **no agent-side fetch or push worked.** Earlier
pushes succeeded only because the operator commit script runs as root, and
`exec.rs` skips the wsgit drop for a privileged caller.

### What was changed, and what was not

The two deploy orchestrators fetch only to verify `HEAD == origin/main`. That
verification now uses `ls-remote`, which is read-only and writes no `FETCH_HEAD`
(`scripts/guard-deploy-stage`, `scripts/deploy-guard`). `SSH_AUTH_SOCK` is
recovered from the ancestor chain because sudo strips it. Root push is not a
sanctioned path: plain ssh is meant to fail, and the provisioned key is loaded
by the wrapper rather than by the caller's agent.

## Git identity forwarded an unreachable agent socket 2026-12-01

With the shell defect fixed, the next failure surfaced:

```
$ git push origin main
git-ssh-wrapper: provisioned agent socket unreachable: Permission denied (os error 13)
```

`forwarded_agent_socket()` used the caller's `SSH_AUTH_SOCK`. In this fleet that
is the desktop keyring socket, `/run/user/1000/keyring/ssh`. Its parent
`/run/user/1000` is `0700 agent:agent`, so `wsgit` cannot traverse it and even
`stat` fails with EACCES. The forwarded socket was never the provisioned one.

SPEC-GIT-WSGIT 6.1 step 3 already defines the reachable source: provisioning
loads each fleet user's key into a persistent per-user agent at
`/run/workspace-guard-agents/<user>/agent.sock`, root-owned, with `wsgit`
traverse on the directory and connect on the socket by ACL. Verified live:

| Object | Owner/mode | `wsgit` grant |
|--------|-----------|---------------|
| `/run/workspace-guard-agents/agent` | `root:root 0711` | `user:wsgit:--x` |
| `.../agent/agent.sock` | `root:root 0620` | `user:wsgit:-w-` |
| `ssh-keys/agent/id_ed25519` | `root:root 0600` | none (S6 holds) |
| `ssh-keys/agent/id_ed25519.pub` | `root:root 0644` | world-readable |

Fix: `provisioned_agent_socket(username)` resolves that one explicit path and
fails with a remediation hint naming
`workspace-guard-ssh-agent@<user>.service`. The caller's socket is no longer
read at all, so there is no chain and no substitute source. Regression:
`git_identity_uses_the_provisioned_socket_not_the_caller_env`, plus a shell
regression pinning the agent root across the wrapper and
`scripts/lib/guard-ssh-agent.sh`.

## IdentityFile named the public half 2026-12-01

With the socket reachable, ssh connected and accepted the host key, then failed:

```
Load key "/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519.pub": error in libcrypto
git@github.com: Permission denied (publickey).
```

`main()` appended `.pub` to the provisioned key path and passed that as
`IdentityFile`. ssh parses `IdentityFile` as a private key, so offering the
public half fails in libcrypto and no key is offered.

The correct agent-only form names the key pair: ssh reads the adjacent
world-readable `.pub` and takes the private operation from the agent. The
`0600` root-owned private key is never opened, so S6 still holds. `build_ssh_argv`
now takes the identity path unchanged. Regression:
`argv_pins_identity_file_and_known_hosts` asserts the pair path and asserts that
no argument ends in `id_ed25519.pub`.

## Hook broker compared two path namespaces 2026-12-01

With SSH working, the first agent commit reached the broker and was refused:

```
$ git commit -F <msg>
hook broker: hook path is not the verified policy file
```

`verify_hook` compared the request path as a string against
`git_dir.join("hooks").join(name)`. The guard resolves the git dir with
`rev-parse --absolute-git-dir`, so the expected name is absolute. Git hands the
hook the path from `git_path()`, which is worktree-relative:

```
$ git rev-parse --git-path hooks/pre-commit
.git/hooks/pre-commit
$ git rev-parse --absolute-git-dir
<repo>/.git
```

The two never matched, so every hook was refused and no commit could run. This
is a defect in the broker introduced with it rather than in the hooks: the earlier
root commits succeeded because a privileged caller takes no hook channel.

Fix: `resolved_hook_path` anchors a relative request at the client's real
working directory and normalises lexically, so both names are compared in one
namespace. The cwd is the client's own `current_dir()`, a kernel fact rather
than a caller claim. The existing root:root, `0755` and immutability checks still
gate execution, and `symlink_metadata` still rejects a symlink, so anchoring
can only select the verified file or refuse. Regression:
`a_worktree_relative_hook_path_resolves_to_the_verified_file`.

## ssh-agent refuses the Git identity by peer uid 2026-12-01

The first agent commit through the broker succeeded (`3b66fdb`). The push then
failed with a private-key read, which S6 forbids:

```
$ git push origin main
Load key "/usr/lib/workspace-guard/ssh-keys/agent/id_ed25519": Permission denied
git@github.com: Permission denied (publickey).
```

The cause is in the provisioned agent's own log rather than in the wrapper:

```
$ journalctl -u workspace-guard-ssh-agent@agent.service
guard-ssh-agent: agent key loaded; wsgit has connect access
uid mismatch: peer euid 997 != uid 0
uid mismatch: peer euid 997 != uid 0
```

OpenSSH `ssh-agent` checks the connecting peer's credentials with `getpeereid`
and refuses any euid that is neither its own nor root. The service runs the
agent as **root**, so `wsgit` (997) is refused by the agent itself. The ACL
connect grant (`user:wsgit:-w-`) is necessary but not sufficient: it passes the
kernel permission check and then fails the application-level uid check. With no
agent key available, ssh falls back to reading `IdentityFile` as a private key,
which `0600 root:root` correctly denies.

This is a defect in the credential model of SPEC-GIT-WSGIT 6.1 step 3 rather than in
the wrapper. "Root-owned agent, `wsgit` connects by ACL" cannot work with stock
OpenSSH. Every earlier layer masked it: the shell exec failure, the unreachable
socket, and the public-half `IdentityFile` each failed before the peer check was
reached.

The arrangement that satisfies the peer check is to run the per-user agent as
the Git identity and have root load the key into it, since root is exempt from
the check. That keeps the private key file `0600 root:root` and unreadable by
`wsgit`, but it moves key material into a `wsgit`-owned process address space.
`operator-probe-agent-uid.sh` confirms the root exemption empirically before any
change is made.

## Operator decision 2026-12-01: contain ssh, do not defer

The operator rejected sequencing the containment as a later follow-up and
directed that it land in the same piece of work. Recorded so the reasoning is
not lost: shipping the agent fix alone would leave a known-open bypass live and
call it progress. Rule 13 requires every gap to be surfaced and closed rather than
carried forward as an accepted partial delivery.

### What containment has to overcome

Three findings, all verified on the host:

1. **The binary lock is not installed here at all.**
   `/usr/lib/workspace-binary-guard/` does not exist, `lock-state.yaml` is
   absent, and `/usr/bin/sudo` and `/usr/bin/pkexec` are stock setuid binaries.
   Every bootstrap run prints `binary lock not installed on this host`.
   Containing `ssh` therefore means enabling the whole containment layer,
   including `sudo`, `pkexec` and `mount`. That is host-wide and must be
   verified immediately after install.

2. **The policy engine cannot express the requirement.** Of the five kinds in
   `src/binary_guard/main.rs:87`, only `arg-validate-all-users` and
   `pass-through` admit non-root, and both are deny-list or no-op. There is no
   allow-list and no uid- or parent-specific allow. The wrapper itself passes
   `-o IdentityAgent=`, so any pattern blocking that breaks the wrapper. The
   `regex` crate has no lookaround, so "any host except github.com" is not
   expressible either. A new kind is required.

3. **Enabling the lock would brick SSH by itself.**
   `res/binary-lock.yaml:5189` gives `git-ssh-wrapper`
   `policy: deny-all-non-root` with a real path. Installing the lock places a
   deny-all-non-root guard at the wrapper's own path, which executes as `wsgit`.
   That entry must be corrected before any install.

Also: `ssh` has no explicit rule in `config/binary_guard_policy_rules.yaml`
(only sudo, pkexec, passwd, newuidmap, newgidmap, git, `*`, podman), and
`BINARY_LOCK_EXTRA_PATHS` skips names without one
(`scripts/lib/binary-lock-yaml.sh:142`).

### The corrected policy shape

An earlier draft denied every non-root caller except `wsgit`-from-the-wrapper.
That was wrong, and the operator's question about future outbound ssh exposed
it. Denying the fleet user buys nothing: after the agent runs as `wsgit`,
OpenSSH admits only its own uid or root, so `agent` (1000) **cannot connect to
the socket at all** and holds no signing oracle. Surface S19 is exclusively a
`wsgit` problem.

The policy therefore constrains only the Git identity:

| Caller | Decision |
|--------|----------|
| root | allow |
| `wsgit` with session marker and the installed wrapper as parent executable | allow |
| `wsgit` failing either condition | refuse |
| any other uid | allow |

Inbound ssh is unaffected in every case: containment applies to the `ssh`
client rather than to `sshd`.

### Residual accepted

Key material resides in a `wsgit`-owned address space (S20). At the
`ptrace_scope=2` required by REQ-EXEC-121 this is equivalent to the root-owned
arrangement, because `wsgit` holds no `CAP_SYS_PTRACE`. The live host is at
`1`, which is already a registered drift. At `1`, ptrace is permitted only for
a caller's own descendants, `/proc/pid/mem` and `process_vm_readv` use the same
`PTRACE_MODE_ATTACH` check, and cores pipe to root-owned apport. The agent is
systemd-spawned, so no `wsgit` process is its ancestor.

### Documentation corrected in this pass

- SPEC-GIT-WSGIT 6.1 rewritten: agent runs as `wsgit`, provisioned socket rather
  than the caller's, `GIT_SSH` rather than `GIT_SSH_COMMAND`, `IdentityFile` as
  the key pair, new step 7 for containment, S19 and S20 added, G12 re-opened.
- SPEC-GIT-WSGIT 15.3 rewritten: the original DNS-failure assertion could not
  distinguish "ssh ran" from "ssh never ran", so the PASS was wrong.
- SPEC-GIT-WSGIT 13.6: S16 now reproduces on the host as EACCES during a
  successful agent commit, with the errno difference from the guest recorded.
- SPEC-GIT-IDENTITY amendment corrected, including the root-owned-agent error.
- REQ-GGUARD-193 amended; REQ-GGUARD-217 and 218 added.
- SPEC-BINARY-LOCK 3.1: the policy table listed four kinds and described
  `arg-validate` incorrectly; it now lists six with the real exit codes, and
  documents `git-identity-only`.

## Policy manifests missed by the declared globs 2026-12-05

### Defect

Three root-owned gate policy files matched no entry in
`config/shared_locked_paths.yaml` `glob_patterns`, so the worktree ACL walk
granted the agent write on them:

| manifest | repos exposed | why it was missed |
|---|---|---|
| `banned_words_exceptions_v5.yaml` | 11 | `*_exceptions.yaml` does not match the `_v5` suffix |
| `file_classifications.yaml` | 8 | never declared |
| `markdown_docs.yaml` | 1 | only `.markdown_docs_exceptions.yaml` was declared |

An agent that can write the banned-words exemption manifest can exempt itself
from the banned-words gate. Repos whose `config/` is root-owned were already
covered by the root-owned directory test in `is_locked_policy`; the exposure was
exactly the repos with an agent-owned `config/`.

### Remediation

`fc3c788` declared all three at `0o644`. The regression test
`is_locked_policy_follows_the_declared_path_lists` was run red against the
undeclared state before the YAML change. Verified live after deploy: 89
manifests across all repos, 0 agent-writable.

### Verification that was insufficient

The first verification used `test -w` on each policy file and reported the
bypass closed. That was wrong. `test -w` tests write permission on the file
inode. It cannot observe unlink permission, which comes from the parent
directory. See the next section.

## A root-owned policy file in an agent-writable directory 2026-12-05

### Defect

`config/` was agent-writable and non-sticky in 13 repositories: 11 project
checkouts (`agent:agent 0775`) and the two probe clones (`wsgit:wsgit 0775`
carrying `user:1000:rwx`). POSIX unlink permission derives from the directory,
so the agent could remove a root-owned `0644` policy file and recreate it
agent-owned. No write ever touched the original inode, so every file-level
lock and every file-level write check passed while the bypass was open.

Measured on the probe clone after `fc3c788`:

```
config/banned_words_exceptions_v5.yaml   root:root 644   (not writable)
config/                                  wsgit:wsgit 775 user:1000:rwx
```

### Why the two modules disagreed

`reconcile.rs` already implemented the correct invariant: `<repo>/config/` to
`root:root 0755` and its direct `*.yaml` children to `root:root 0644`
(SPEC-GIT-GUARD 8.3, WORKSPACE-CI AGENTS.md Article II §6). But reconcile runs
only after a mutating porcelain, and `clone` and `init` are not in that set.
`gitacl::is_locked_policy` knew only the compiled basename globs and root-owned
directories, so the ACL walk granted the agent `rwx` on a `config/` directory
the agent still owned. The directory invariant therefore depended on a
later mutating operation that never came.

### The measured universe

80 distinct `config/*.yaml` basenames exist across the workspace. 78 are
root-owned policy. Only two are application configuration, both in
WORKSPACE-BROWSER: `config.linux.yaml` (tracked) and `config.local.linux.yaml`
(gitignored, generated by `make setup`). The `.yaml` child filter already
excludes every other non-policy entry: `*.example`, `*.toml`, `*.bak.*`, and the
`himalaya/`, `aide/`, `auditd/`, `sandbox/`, `systemd/` subdirectories.

A blanket `config/` recursive-tree lock was considered and rejected: it would
also root-lock those non-policy children, and `recursive_tree_paths` applies to
every guarded worktree.

### Remediation

One structural declaration, `policy_dir_paths` in `shared_locked_paths.yaml`,
compiled to `POLICY_DIR_PATHS`, drives the ownership lock, the worktree ACL walk
and reconcile. The directory is claimed `root:root 0755` with no named grant;
its direct `.yaml` children are policy; every other child keeps its owner and
grants. Non-recursive, repository root only.

WORKSPACE-BROWSER's two runtime files move to `runtime/` first, so the rule is
universally true before the directory lock deploys. Deploying the lock while
they were still in `config/` would have root-locked them on the next mutating
operation and broken `make setup`.

A file-level write check is not accepted as evidence for this defect, because it
passed while the bypass was open.

### Verification of the deployed fix (`0fd6e19`)

An agent-side probe ran against the live host after `deploy-guard`, covering
every repository with a `config/` directory:

- 33 directories reported `root:root 0755`; 0 directory holes, 0 file holes.
- 33 create probes refused. Creating an entry in a directory requires exactly
  the write permission POSIX unlink requires, so a refused create measures the
  unlink capability directly against real deployed state.
- 27 non-policy entries (templates, `*.toml`, `*.bak.*`, subdirectories) stayed
  agent-editable, confirming the rule is non-recursive and child-selective.
- Ordinary worktree (`git-guard/src`, `Makefile`, `README.md`) stayed editable.
- The `WSACL` clone probe kept an editable worktree and a locked `config/`.
- WORKSPACE-BROWSER `runtime/` and both generated files stayed editable, while
  its `config/` remained the locked policy directory holding 10 manifests.

Two unit tests were proven RED against the undeclared state and GREEN after the
declaration: the directory carries no agent write grant while non-policy
children keep theirs, and the ownership lock surfaces failure when unprivileged.

### Executing unlink probe (REQ-GGUARD-238 satisfied)

The destructive probe was then run against a root-owned policy file in the
disposable `WSACL` clone, as the unprivileged agent:

- Target: the 15-byte swallow-exemptions manifest, `root:root 0644`, inside a
  `root:root 0755` directory.
- `lsattr` reported `--------------e-------`: **no immutable flag**. This matters,
  because an immutable flag would also refuse the unlink and would prove nothing
  about the directory rule.
- `rm` returned `Permission denied` and the file survived unchanged.
- A follow-up create in the same directory was also refused.
- Control: an unlink of an agent-owned file in an agent-writable directory
  succeeded, so the probe exercises a real removal path and the refusal above is
  meaningful.

With no immutable flag present, the refusal can only come from the directory
permission. That is the exact mechanism S21 described, now closed. G35 is
IMPLEMENTED.

An earlier verifier assertion also failed for the wrong reason: it demanded that
WORKSPACE-BROWSER have no `config/` directory at all. The directory correctly
remains as the policy directory; only the two application-config files moved.
The assertion was corrected. The product needed no change.

### Documentation corrected in this pass

- SPEC-GIT-WSGIT 4.4 rewritten: both principals named, mask never widened,
  4.4.1 policy entries carry no named grant, 4.4.2 the policy-directory rule and
  the unlink threat, prune list corrected to include the boot overlays.
- SPEC-GIT-WSGIT 13.1: S21 added.
- SPEC-GIT-GUARD 8.2: `clone` and `init` are covered by the pre-exec lock rather
  than by reconcile. 8.3 item 2 and 8.4 now name `POLICY_DIR_PATHS` and the
  non-policy child exclusion.
- REQ-GGUARD-238 added; REQ-GGUARD-176 manifest wording corrected.
- WORKSPACE-BROWSER SPEC-ARCHITECTURE 4 and 9, REQ-PROVISIONING FR-2.x, PLAN 3.2
  and README: runtime config relocated to `runtime/`, with the reason recorded.

## The clone editability defect, and the verification failure that hid it

The reported problem was that a cloned checkout could not be edited. The
directory-lock pass above closed a different defect and was declared done
without measuring a fresh clone. That was a verification failure, recorded here
so the reasoning is auditable.

Measured on a real fresh clone after the directory lock deployed: `config/` was
`root:root 0755` and the policy unlink was refused, yet
`config/agent-git-identity.example` and `config/aide` carried a base-only ACL
with no agent grant. A second git invocation granted them. The walk itself was
correct; the ordering was the defect. `lock_at` ran `gitown::apply`, which
carries the worktree ACL walk, before the ownership claims, so the walk
classified the tree while Git still owned `config/`.

Fix (`bb44d19`): the ownership split and ACL walk now run last in `lock_at`,
after the recursive tree, individual file, policy directory and glob claims.

Verified after deploy, on a brand-new clone with no second invocation:

- `config/` `root:root 0755`; policy unlink refused with no immutable flag.
- Template, `aide/`, `git-guard/src`, `Makefile`, `README.md` all agent-editable.
- A real append into the template succeeded.

Existing repositories were **not** repaired by the deploy itself: the shell ACL
migration left `WSCLONEPROBE`, `WSACL` and `WSVERIFY` with locked `config/`
children. One guard-mediated git invocation per repository runs the reordered
lock and heals them. Measured across the workspace: 35 repositories healed,
0 non-policy `config/` entries still locked.

## The parent walk undid the heal

That heal did not hold. Measured next: `git -C WSACL status` left the template
editable, then `git -C projects status` locked it again. Three non-policy files
per clone were affected, in every clone including a brand-new one. The earlier
"35 healed" claim was therefore wrong as a statement of durable state.

Cause: the enclosing `projects/` repository is itself a worktree, and its grant
walk descended into each nested clone. It reached the clone's root-owned
`config/`, classified it as policy through the root-owned-directory rule, and
propagated that state to every descendant, stripping the grants the clone's own
invocation had just written.

Fix (`d0ce07e`): the walk skips any subdirectory containing a `.git` entry. Each
repository owns its own worktree and its own guard invocation runs the lock and
the grant walk. The regression test was proven RED with the boundary check
removed and GREEN with it restored; as root it chowns the nested `config/` to
root to reproduce the live classification.

Verified after deploy, in the order that exposed the defect: heal every
repository, then walk the parent, then measure.

- `WSACL`, `WSVERIFY`, `WSCLONEPROBE`, `WSCLONEFRESH`: 77 files each, 0 locked.
- `WORKSPACE-GUARD`: 78 files, 0 locked.
- Every `config/` directory still locked, so protection was not traded away.

One verifier assertion was corrected during this pass: it counted root-owned
build artifacts directly under `target/`, which is a declared prune tree. The
agent's own build path was confirmed working (`target/agent/debug` is
`agent:agent 0775`, `cargo check` exit 0), so those artifacts sit outside the
grant walk by design.

## Ownership drift in an existing checkout, and the full on-disk scan

A space-safe scan over every repository's tracked worktree files then found one
repository still broken: `WORKSPACE-OS`, 277 files without an agent grant. The
cause was ownership drift rather than the ACL rules. Ordinary directories such as
`src/app/core/conversions`, `tests/storage/drives` and `vendored/sqlite3mc-wasm`
were `root:root`, and the root-owned-directory policy heuristic treats a
root-owned directory as policy for its whole subtree.

The declaration was checked before acting: `recursive_tree_paths` is `.git`,
`individual_file_paths` is `.gitmodules`, `policy_dir_paths` is `config`. Nothing
declares `vendored/`; the guard's "vendored" tier names an exempt-registry tier
rather than a repository tree. The remedy was therefore an ownership repair of
ordinary worktree entries back to `wsgit:wsgit`, leaving declared policy alone. No
control was weakened and no rule was changed.

Two operator passes repaired 1057 then 10 entries. Final measurement:

- 54 repositories, 54 clean, 0 dirty, 0 directory holes.
- 28,541 tracked worktree files checked, all agent-editable.
- `WORKSPACE-OS/config` still `root:root 0755`.

Two verifier defects were corrected during this pass rather than counted as
product failures: a word-splitting loop that broke on filenames containing
spaces, and a final `stat` that assumed `.gitmodules` exists in every repository.

The root-owned-directory heuristic remains over-broad: any root-run build or test
inside a worktree can make an ordinary directory root-owned and strip its subtree.
That is recorded as a design weakness for operator decision, since narrowing it
would change a documented control.

## Root-cause corrections owed (N1), 2026-12-09

Three earlier diagnoses were superseded by measurement. They are recorded here so
the audit trail carries the correction alongside the final analysis.

1. **S16 closed prematurely.** The row was marked RESOLVED because
   `cannot exec 'maintenance': Operation not permitted` stopped appearing in the
   guest after the scope-selects-identity correction. The closure was withdrawn
   on 2026-12-01 when the same class reproduced on the host. The verified cause is
   the two-barrier sequence in RESEARCH-GIT-EXEC-PATH-2026-12 F16: a missing
   `wsgit` execute ACL gives EACCES, and once the ACL is granted the kernel
   capability-dumb check gives EPERM because the confined child's bounding set is
   empty. No permission change removes the second barrier.
2. **The host/guest errno difference called unexplained.** The S16 row said the
   EACCES-versus-EPERM difference between host and guest was unexplained. It is
   explained by which barrier each run reached (F16, SPEC-GIT-WSGIT 13.6). The
   host run hit the missing execute ACL first; the guest run had the ACL and hit
   the capability check. The remaining control is the capless exec-path frontend
   of 7.2, which is now deployed.
3. **The local-transport EPERM attributed to exec-path placement.** The
   `git-upload-pack` EPERM on a `file://` or local clone is not an exec-path
   symlink or diversion problem. SPEC-GIT-WSGIT 7.6 measures the real channel:
   `connect.c` builds `git-upload-pack '<path>'` with `use_shell`, so the child
   execs an absolute `/bin/sh -c`. Neither PATH nor GIT_EXEC_PATH nor the `git-*`
   helper symlinks reach an absolute path. The capability-bearing shell meets the
   empty bounding set and execve returns EPERM. The fix is the child mount
   namespace binding the capless client over that one path. Reinstalling the
   exec-path symlink does not address it.

**The dash-diversion assertion was wrong.** A disposable probe asserted that
`/bin/sh` resolves through a dpkg diversion. Measured on this host: `/bin/sh` is
a relative symlink to `dash` and carries no diversion (`dpkg-divert --list
/bin/sh` is empty). `/usr/bin/dash` does carry a local diversion to
`/usr/lib/workspace-guard/sealed/pkg/dash`, but that is the shell-guard artifact
and sits outside the git exec path. `exec::mountns::prepare` resolves `/bin/sh`
through its symlinks to the real file; it does not depend on a `/bin/sh`
diversion. The probe script lived in `/tmp` and is gone; the assertion is
recorded here as corrected so it stays retired.

## The committed ownership verifier (T3-12 / N8), 2026-12-09

The full on-disk scan that proved the ownership-split fixes lived only in
`/tmp/opencode/hardening-audit/agent-full-scan.sh` and was lost when `/tmp` was
cleared. This is the second loss of verification tooling (the first was the
E2E-1 claim matrix). The durable form is now committed:
`scripts/check-worktree-ownership`, wired into `make check-worktree-ownership`
and `make check-push`.

It measures real state: for the root repository and every top-level project
repository it runs `git ls-files -z` (which triggers the guard ownership lock),
then asserts every tracked worktree file is agent-writable, every directory
holding tracked files allows agent entry creation, and every `config/` policy
directory is `root:root 0755` and refuses agent writes. Root-owned policy YAML
and `.gitmodules` are exempt from the writability requirement. Symlinks are
judged by their parent directory, since a link is edited by unlink+recreate;
dangling links are tracked content.

Scope is stated explicitly: the root repository plus the 41 top-level project
repositories (42 total). Nested foreign reference clones under `refs/`, `work/`
and `third_party/` carry no declared policy and are outside this invariant; the
nested-repository parent-walk defect is covered separately by the unit test
`parent_walk_never_descends_into_a_nested_repository`. The earlier ad-hoc scan
reported 54 repositories because its discovery walked nested checkouts as well;
the committed scan's narrower, stated scope is reproducible.

Verification of the committed verifier:

- GREEN on the live workspace: `REPOS=42 CLEAN=42 DIRTY=0 DIR-HOLES=0
  FILES-CHECKED=20633`, `RESULT: PASS`.
- RED proven against real broken state rather than a fixture: `README.md` chmod 0444
  and `docs/decisions` chmod 0555 in the guard checkout produced
  `FAIL: ... not agent-writable: README.md` and
  `FAIL: ... dir hole (agent:agent, no agent write): docs/decisions`,
  `RESULT: FAIL`, exit 1. Both modes were restored and the scan returned PASS.

Two verifier defects were found and fixed while committing it, rather than
counted as product failures: command substitution strips NUL bytes, so the
`ls-files -z` listing is read from a temp file; and the policy-directory
measurement must run after the `git ls-files` lock, because the pre-lock ACL
mask shows the group-write bit (775) that the lock removes (755).

## N3: the file:// local-transport clone served the wrong store, 2026-12-09

Re-measured after the args.rs transport-operand change. An out-of-scope
`file://` clone aborts with `bad object <commit>` and
`git-pack-objects died with error`; a plain hardlink clone of the same source
succeeds, and the source repo is healthy (`fsck` clean, objects readable).

Root cause: the exec broker handed every brokered child the parent's single
git dir. A `file://` clone serves two repositories on one channel: the source
(`upload-pack`, `pack-objects`) and the destination being created
(`index-pack`). `gitdir::rev_parse_path` honors the `GIT_DIR` environment, so
the pre-set parent dir (the destination) overrode the source-side helpers'
own operand resolution, and `pack-objects` read the destination store, which
does not hold the source's commit.

Fix: resolve the git dir per request (`execbroker::request_git_dir`). A
location operand names the repo (the transport helper's directory); the
clone-destination helpers `index-pack` and `fetch-pack` keep the parent's
validated dir because their fresh repo cannot be resolved from the caller's
cwd; everything else resolves from the request cwd, which `upload-pack` sets
to the source before forking `pack-objects`. The child engine still
scope-checks and locks the result, so no unchecked repository is reachable.

Verification: three unit tests pin the decision
(`transport_helper_targets_its_directory_operand_not_the_parent`,
`clone_destination_helpers_keep_the_parent_git_dir`,
`pack_objects_resolves_from_the_request_cwd`), proven RED by reverting the
decision to the old always-parent behavior. A `file://` clone claim is added
to `scripts/podman/e2e-claims.sh`. The live clone GREEN requires the operator
redeploy (`sudo make deploy-guard`); the installed guard still reproduces the
RED until then.

## Wave 1 status, 2026-12-09

- **T1-2 (hook report ordering).** Proven by the live commits in this session:
  the `check-unstaged` gate runs first, auto-stages the whole tree, and fails
  the first attempt with "Nothing was pre-staged"; the identical re-run then
  executes the remaining gates in order and commits. The ordering is the
  documented one-path flow, observed on every commit here.
- **T1-4.** Closed as superseded per the 2026-12-09 review. No code change.
- **T3-8 / T1-3 / N6.** A self-verifying root script is prepared at
  `/tmp/opencode/operator-wave1-repair.sh`: it diagnoses the sealed-git
  capability and the audit-sink ownership, removes the six disposable probe
  clones (`WSACL`, `WSBARE`, `WSCLONEFRESH`, `WSCLONEPROBE`, `WSTEST1`,
  `WSVERIFY`), enforces the documented audit-sink invariant, and re-measures.
  The foreign packs in `projects/.git` are diagnosed only; their deletion is
  an operator decision because a pack may be referenced by an alternate.
  Agent-side measurement before handoff: `/usr/bin/git` holds the seven
  workload caps, `/usr/lib/git-core/git` is a capless regular file, the six
  probe clones' `.git/hooks` are `root:root`, and `projects/.git` holds 16
  packs. The sealed dir and audit dir are root-only, so their interior probe
  runs inside the script as root.
