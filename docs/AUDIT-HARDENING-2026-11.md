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
4. `.git` uses sticky-directory semantics so `wsgit` cannot unlink root-owned policy files.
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

Implementation note: the first remediation uses a file capability on
`sealed/git` instead of a dedicated uid. This removes Ambient inheritance and
keeps the full root-owned `.git` lock, with far less worktree churn. It leaves
`CAP_DAC_OVERRIDE` in the real-Git process itself. The dedicated-uid design is
still the target for Gate 1 if that residual is unacceptable.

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
- HG-09 (reporting): a skipped gitdir lock now prints `SKIP`, not `PASS`.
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
- HG-01 is mitigated, not fully redesigned. Real Git itself still carries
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

- Decide HG-01 Gate 1: keep the file-capability model, or move real Git to a
  dedicated uid with an empty bounding set.
- Validate the worktree-access mechanism for `wsgit` in QEMU.
- Review `block.rs`, `args*.rs`, `sanitize.rs`, `gitdir.rs`, `ci_integrity.rs`,
  `git_ssh.rs`, yaml-edit, binary lock.
- Verify `git-ssh-wrapper` (`cap_dac_override=ep`) with the same probes.
- Complete HG-08 to REQ-SHG-500 (per-uid log, locking, sync).
- Run `make test-shell` in a guest that has Podman.
- Operator-only: remove stale HG-14 host artifacts; redeploy the host.
