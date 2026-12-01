# Requirements: Podman-Based Linux Test Harness (macOS + Linux Hosts)

**Date:** 2026-07-11
**Status:** ACTIVE
**Type:** Requirements

---

## Background

WORKSPACE-GUARD is a **Linux-only** Rust project. It depends on Linux kernel
features that do not exist on Darwin: file capabilities (`setcap`/`getcap`),
`chattr +i`, `dpkg-divert`, and `getauxval(AT_SECURE)`. Developers on macOS
cannot run `cargo test`, `cargo clippy`, or real guard installation natively.

Today, macOS developers get PATH-faked bats tests (`make test-shell`) and
pre-commit hooks that **skip** Rust fmt/clippy/test/coverage. Linux CI runs
the full gate, but local macOS feedback is incomplete.

Podman on macOS runs containers inside a Linux VM (`podman machine`), providing
a real Linux kernel. This document specifies a **three-tier Podman test
harness** so macOS (and Linux hosts without root) can run the full quality gate
and both deployment-mode E2E sanity check tests locally.

Installation and deployment of the guard remain specified in
[REQ-GIT-GUARD](REQ-GIT-GUARD.md) and
[SPEC-GIT-GUARD-DEPLOYMENT](../specifications/SPEC-GIT-GUARD-DEPLOYMENT.md). This
document covers **verification only**.

See also [ROOT-ONLY-MODE.md](../ROOT-ONLY-MODE.md) for the root-only threat
model exercised in Tier 2.

---

## Core Requirements

### 1. Host Platform Support

- **REQ-POD-001**: The harness shall run on **macOS (Darwin)** via Podman
  Machine and on **Linux** via native Podman (rootless or rootful).
- **REQ-POD-002**: On Darwin, `make init` shall bootstrap Podman (via
  `/opt/workspace-ci/scripts/bootstrap-podman`) and ensure a running Podman Machine.
- **REQ-POD-003**: On Darwin, the pre-push hook (`ci-check-push`) shall run
  `make test-podman` instead of skipping Linux-only checks.
- **REQ-POD-003a**: On Linux, the pre-push hook (`ci-check-push`) shall run
  `make check-push`, which includes `make test-shell` (bats shell suite) and
  `make test-podman-provision` (host-provision
  phases 0-4 in a privileged Podman container).
- **REQ-POD-004**: On Darwin, pre-commit hooks for `cargo-fmt`, `cargo-clippy`,
  and `verify-coverage` may remain skipped on the host; Tier 1 inside the
  container covers fmt, clippy, check, and test.

### 2. Container Image

- **REQ-POD-010**: The test image base shall be **`ubuntu:22.04`**.
- **REQ-POD-011**: The image shall install system packages equivalent to Linux
  `make init`: `build-essential`, `pkg-config`, `git`, `curl`, `ca-certificates`,
  `libcap2-bin`, `e2fsprogs`, `file`, `bats`, `dpkg-dev`, and a stable Rust
  toolchain via rustup.
- **REQ-POD-012**: The image shall be defined in `Containerfile.test` at the
  repo root and tagged `workspace-guard-test:ubuntu-22.04` by default.

### 3. Volume Mount and Layout

- **REQ-POD-020**: Containers shall mount the `projects/` sibling directory
  (parent of WORKSPACE-GUARD and WORKSPACE-CI) at `/projects` read-write so
  `cargo` artifacts persist across runs.
- **REQ-POD-021**: Container working directory shall be
  `/projects/WORKSPACE-GUARD`.
- **REQ-POD-022**: The host harness shall require only the guard checkout
  (`${PROJECTS_ROOT}/WORKSPACE-GUARD`); the guard E2E tiers and their
  `scripts/lib` helpers are taken from it. A deployed CI mount is not required.

### 4. Tier 0 :  macOS Host Shell Tests

- **REQ-POD-030**: On Darwin only, `make test-podman` shall run `make
  test-shell` on the host **before** any Podman tiers. This exercises bats
  PATH fakes that do not require a Linux kernel.
- **REQ-POD-031**: On Linux hosts, Tier 0 is skipped; shell tests run inside
  Tier 1.

### 5. Tier 1 :  Non-Privileged Quality Gate

- **REQ-POD-040**: Inside an unprivileged `ubuntu:22.04` container, the harness
  shall run, in order: `make lint`, `make check`, `make test`, `make
  test-shell`, `make build-binary-guard`.
- **REQ-POD-041**: Any failure in Tier 1 shall abort the harness with a
  non-zero exit code.

### 6. Tier 2 :  Root-Only E2E (Same Container, Root)

- **REQ-POD-050**: After Tier 1 in the same container session, the harness
  shall run `scripts/podman/e2e-root-only.sh` as container root. The script is a
  **no-op entry point**: it asserts it is root, reports that root-only deployment is covered
  by the Tier 1 root-only integration suite, and exits 0 without installing or
  uninstalling the guard.
- **REQ-POD-051**: Root-only deployment shall be asserted by the Tier 1
  root-only feature combination (`cargo test --no-default-features --features
  root-only --test integration_test`) run as container root inside
  `tier1-test.sh`. Agents never configure identity; production agents consume
  root-locked per-user `~/.gitconfig` (and SSH keys via `git-ssh-wrapper`) per
  [SPEC-GIT-IDENTITY](../specifications/SPEC-GIT-IDENTITY.md).
  Harness shall not use `GIT_AUTHOR_*` / `GIT_COMMITTER_*` env injection.
- **REQ-POD-052**: Tier 2 shall leave no installed guard on the host: it
  performs no install, so no uninstall step is required. (Tier 3, which does
  install, uninstalls via `scripts/install-git-guard uninstall` before the
  container exits.)

### 7. Tier 3 :  Capability E2E (Privileged Container)

- **REQ-POD-060**: Tier 3 shall run in a **separate** `--privileged`
  `ubuntu:22.04` container (not optional in default `make test-podman`).
- **REQ-POD-061**: Tier 3 shall create a non-root `agent` user, install the
  guard in **capability mode** (default build), and verify:
  - `getcap /usr/bin/git` shows required capabilities
  - `/usr/bin/git.original` is mode `0700` root:root
  - as `agent`: `git status` passes; `git reset --hard` is blocked
  - as `agent`: direct execution of `/usr/bin/git.original` fails
- **REQ-POD-062**: Tier 3 shall uninstall the guard before the container exits.
- **REQ-POD-063**: `make test-podman-quick` shall run Tiers 0-2 only, skipping
  Tier 3 for faster iteration.

### 8. Makefile Targets

- **REQ-POD-070**: The Makefile shall expose: `init`, `init-check`,
  `test-podman`, `test-podman-quick`, `test-podman-provision`, and `check-push`
  (the latter includes `test-podman-provision` on Linux). System packages are
  `config/system-deps.yaml` and resolved via `/opt/workspace-ci/scripts/install-system-deps`
  (no inline `brew install` / `apt-get` in the Makefile).
- **REQ-POD-071**: The Makefile shall expose guard install targets
  (`build-guard`, `deploy-guard`, `uninstall-guard`, `check-guard-host-exec`)
  that invoke the in-repo installer `scripts/install-git-guard`, with the
  build routed through `scripts/guard-release-exec` and the install run from the
  sealed release tree by `deploy-guard` (REQ-SHG-610). No root-mode target may
  stage a checkout copy for execution (AUDIT-HARDENING-2026-11 HG-16).
- **REQ-POD-072**: `moon.yml` task `build-guard` shall resolve via
  `make build-guard` without error.

### 9. Shell Portability

- **REQ-POD-080**: All harness scripts under `scripts/podman/` and
  `scripts/test-in-podman.sh` shall avoid bash process substitution per
  `/opt/workspace-ci/docs/specifications/SPEC-PORTABILITY.md`.
- **REQ-POD-081**: Harness scripts shall use `set -euo pipefail`.
- **REQ-POD-082**: Harnesses shall not use inline executable payloads.
  Podman entrypoints shall be checked-in, extension-qualified scripts.
  `bash -c`, `sh -c`, interpreter `-c`/stdin/heredoc forms, and dynamically
  generated executable source are prohibited except where a test explicitly
  verifies that the shell guard blocks the form.

### 10. Non-Interactive Install

- **REQ-POD-090**: `scripts/lib/guard-install.sh` shall honour
  `GUARD_NONINTERACTIVE=1` to skip the `[y/N]` installation prompt (required
  for container E2E).

---

## Success Criteria

1. On macOS with Podman Machine running: `make test-podman` exits 0.
2. Darwin pre-push runs `make test-podman` and blocks push on failure.
3. Tier 3 verifies real `setcap` and non-root policy enforcement inside a
   privileged container.
4. No guard binaries remain installed on the host after the harness completes
   (install/uninstall occur only inside ephemeral containers).

---

## References

- [SPEC-PODMAN-TESTING](../specifications/SPEC-PODMAN-TESTING.md): implementation
- [REQ-GIT-GUARD](REQ-GIT-GUARD.md): guard functional requirements
- [ROOT-ONLY-MODE.md](../ROOT-ONLY-MODE.md): root-only threat model
- [SPEC-PORTABILITY](../../../WORKSPACE-CI/docs/specifications/SPEC-PORTABILITY.md): shell portability
