# Specification: Podman-Based Linux Test Harness

**Date:** 2026-07-11
**Status:** ACTIVE
**Type:** Specification
**Parent:** [REQ-PODMAN-TESTING](../requirements/REQ-PODMAN-TESTING.md)

---

## 1. Overview

This spec defines the **dev sanity check** layout for running WORKSPACE-GUARD's
Linux quality gate and guard-install E2E via Podman. It enables macOS developers
to iterate quickly without a dedicated Linux box.

Authoritative capability and policy-matrix E2E on a real guest is an external
release-signoff responsibility. This specification covers only the local
Podman sanity harness.

```
Host (Darwin or Linux)
  |
  |-- Tier 0 (Darwin only): make test-shell (bats + PATH fakes)
  |
  |-- Tier 1+2 (podman run, ubuntu:22.04, non-privileged, root inside)
  |     make lint / check / test / test-shell / build-binary-guard
  |     e2e-root-only.sh (root-only deployment no-op; covered by Tier 1)
  |
  |-- Tier 3 (podman run --privileged, ubuntu:22.04)
        e2e-capability.sh (install capability guard, non-root sanity check, uninstall)
```

Orchestrator: `scripts/test-in-podman.sh`

---

## 2. Files

| Path                                  | Role                                                          |
| ------------------------------------- | ------------------------------------------------------------- |
| `Containerfile.test`                  | `FROM ubuntu:22.04`; apt + rustup toolchain                   |
| `scripts/test-in-podman.sh`           | Top-level orchestrator                                        |
| `scripts/podman/ensure-machine.sh`    | Darwin: start Podman Machine; pull base image                 |
| `scripts/podman/tier1-test.sh`        | Tier 1 quality gate (unit + feature-gated integration)        |
| `scripts/podman/run-tier12.sh`        | Non-privileged container: Tier 1 + Tier 2                     |
| `scripts/podman/run-tier3.sh`         | Privileged container: Tier 3                                  |
| `scripts/podman/e2e-root-only.sh`     | Root-only deployment no-op (covered by Tier 1 integration)    |
| `scripts/podman/e2e-capability.sh`    | Capability install sanity check (runs inside container)       |
| `scripts/podman/e2e-policy-matrix.sh` | Policy-matrix live vectors (Tier 3, after capability install) |

---

## 3. Container Image (`Containerfile.test`)

Base: `ubuntu:22.04`.

Packages (mirrors Linux `make init`):

```dockerfile
build-essential pkg-config git curl ca-certificates
libcap2-bin e2fsprogs file dpkg-dev ripgrep
bats-core v1.13.0 (install.sh /usr/local; apt bats on 22.04 is too old)
```

Rust: rustup stable minimal profile; components `clippy`, `rustfmt`.

Default tag: `workspace-guard-test:ubuntu-22.04` (overridable via
`WORKSPACE_GUARD_TEST_IMAGE`).

Build command (from repo root):

```bash
podman build -f Containerfile.test -t workspace-guard-test:ubuntu-22.04 .
```

---

## 4. Volume Mount

```text
Host:  <workspace>/projects/          -->  Container: /projects/
       ├── CI/
       └── WORKSPACE-GUARD/            -->  workdir: /projects/WORKSPACE-GUARD
```

`PROJECTS_ROOT` resolves to `$(cd "$REPO_ROOT/.." && pwd)`.

Mount flag: `-v "${PROJECTS_ROOT}:/projects:rw"`

Precondition: `${PROJECTS_ROOT}/WORKSPACE-GUARD` is the guard checkout; the
harness and its install helpers live under that mount (`scripts/`, `scripts/lib`).
No deployed CI mount is required for the guard E2E tiers.

---

## 5. Podman Binary Resolution

Harness scripts resolve Podman in this order:

1. `real-podman` on `PATH` (WORKSPACE-CI boot dir wrapper bypass)
2. `podman` on `PATH` (Homebrew on Darwin, system on Linux)

Destructive commands blocked by `podman-guard` (`system reset`, `rm -a`, etc.)
are not used by this harness.

---

## 6. Tier 0 : Darwin Host

When `uname -s` is `Darwin`, before building the image:

```bash
make test-shell
```

On Linux hosts, Tier 0 is skipped.

---

## 7. Tier 1 : Quality Gate (Inside Container)

`scripts/podman/run-tier12.sh` runs:

```bash
podman run --rm \
  -v "${PROJECTS_ROOT}:/projects:rw" \
  -w /projects/WORKSPACE-GUARD \
  "${IMAGE}" \
  bash -c 'set -euo pipefail; bash scripts/podman/tier1-test.sh; bash scripts/podman/e2e-root-only.sh'
```

`tier1-test.sh` runs unit tests for both feature combinations, then:

- **Capability-mode integration** as non-root `testagent` (uid 1002)
- **Root-only integration** as container root
- **`make test-shell`** as `testagent` (shell tests assume non-root owner semantics)

Tier 1 does **not** prove capability-mode install properties (`setcap`,
`0700 git.original`); those are Tier 3 only.

Then invokes `e2e-root-only.sh` in the same container session (second
`podman run` is avoided by chaining in one `bash -c`).

---

## 8. Tier 2 : Root-Only E2E

`scripts/podman/e2e-root-only.sh` (container root required) is a **no-op**. It
verifies it is running as container root, prints that root-only deployment is
covered by the Tier 1 root-only integration suite, and exits 0. It performs no
guard install or uninstall, needs no deployed CI mount, and no longer consumes
`BUILD_MODE=root-only` / `FORCE_ROOT_ONLY=1` / `GUARD_NONINTERACTIVE=1`.

The root-only deployment properties are exercised by the Tier 1 root-only
feature combination (`cargo test --no-default-features --features root-only
--test integration_test`) run as container root inside `tier1-test.sh`, in the
same container session.

Historical context: Tier 2 previously installed the guard in root-only mode via
the now-removed `/opt/workspace-ci/scripts/bootstrap-workspace-guard install`,
ran a fresh-repo sanity check (root-local `git config` identity; `git status`
succeeds, `git reset --hard` blocked), then uninstalled. That obsolete install
path is gone. Guard installs now run only through the in-repo installer
(`scripts/install-git-guard`, invoked by `make deploy-guard`); the
Tier 3 host-exec E2E drives that installer directly.

---

## 9. Tier 3 : Capability E2E

`scripts/podman/run-tier3.sh`:

```bash
podman run --rm --privileged \
  -v "${PROJECTS_ROOT}:/projects:rw" \
  -w /projects/WORKSPACE-GUARD \
  "${IMAGE}" \
  bash scripts/podman/e2e-capability.sh
```

`scripts/podman/e2e-host-exec.sh`:

1. Create `agent` user (uid 1001) if missing; add to `sudo` (simulates fleet misconfig).
2. Copy `host-provision.yaml` / `home-lock-users.yaml` from `.example`.
3. `export GUARD_NONINTERACTIVE=1` + `WORKSPACE_ADMIN_PASSWORD`; run
   `provision-host` phases 0-4 (admin break-glass, sudo audit, identities).
   Phase 5 is `make deploy-guard`, which installs only a pushed, sealed
   release. The e2e tests the tree under test, so it runs the same steps
   directly: `make build-guard`, `install-git-guard check-host`,
   `install-git-guard install-host-exec`, `install-exempt-registry`,
   `check-guard-host-exec-readonly`, then the provision marker.
4. Verify `getcap /usr/bin/git` includes `cap_setpcap`, `cap_chown`,
   `cap_dac_override`, and `cap_fowner`, and excludes `cap_fsetid`.
5. Verify `agent` ∉ `sudo` and `/usr/lib/workspace-guard/host-provision.ok` exists.
6. As `agent`: sanity check repo (`git status` pass, `git reset --hard` blocked).
7. As `agent`: `/usr/bin/git.original` must fail (not executable).
8. `bash scripts/podman/e2e-policy-matrix.sh` (plumbing, switch, bypass vectors).
9. `bash scripts/install-git-guard uninstall`

`--privileged` is required so `setcap` and `chattr` behave like bare metal.
Rootless Podman is a development sanity check only: `chattr +i` is not
permitted there, so the run stops at `install-exempt-registry`. Release
sign-off uses a separate real-Linux guest harness.

---

## 10. Darwin Podman Machine (`ensure-machine.sh`)

On Darwin:

1. Fail if `podman` is not on `PATH` (hint: `make init`).
2. If `podman info` fails, run `podman machine init` (if no machine exists)
   then `podman machine start`.
3. `podman pull docker.io/library/ubuntu:22.04`

On Linux: verify `podman` exists; pull base image.

---

## 11. Makefile Targets

```makefile
init:           bootstrap-homebrew + install-system-deps --install
                + bootstrap-rust + gitleaks + bootstrap-podman + ensure-machine.sh
init-check:     install-system-deps --check (config/system-deps.yaml)
test-podman:    init-check + scripts/test-in-podman.sh (all tiers)
test-podman-quick: init-check + TEST_PODMAN_QUICK=1 + scripts/test-in-podman.sh
test-podman-provision: init-check + scripts/podman/run-tier3-provision.sh (phases 0-4)
check-push:     lint + check + test + test-shell + test-podman-provision (Linux pre-push)
hook-check-push:      pre-push hook entry: test-podman (Darwin) | check-push (Linux)
hook-verify-coverage: pre-push hook entry: SKIP (Darwin) | sealed run-hook ci_verify_coverage (Linux)

build-guard:               sudo make build-guard   (routes via scripts/guard-release-exec)
deploy-guard:              sudo make deploy-guard  (sealed release install)
uninstall-guard:           sudo make uninstall-guard
check-guard-host-exec:     make check-guard-host-exec
```

`make build-guard` runs `scripts/install-git-guard build-only` through
`scripts/guard-release-exec`, from the published immutable release.
`make deploy-guard` runs `install-git-guard
install-host-exec` from the sealed release tree (REQ-SHG-610). The
`install-guard-host-exec` and `reconcile-guard-host-exec` targets hard-fail
and name `deploy-guard`. The e2e harnesses call the scripts directly.

`scripts/test-in-podman.sh` calls `ensure-machine.sh` at startup (machine
ready + base image pull) before Tier 0.

---

## 12. Pre-commit Integration

| Hook              | Darwin behaviour                                           | Linux behaviour                                      |
| ----------------- | ---------------------------------------------------------- | ---------------------------------------------------- |
| `cargo-fmt`       | SKIP (Tier 1 covers)                                       | `cargo fmt --check`                                  |
| `cargo-clippy`    | SKIP (Tier 1 covers)                                       | `cargo clippy`                                       |
| `ci-check-push`   | `make test-podman` (includes host-provision in Tier 3)     | `make check-push` (includes `test-podman-provision`) |
| `verify-coverage` | SKIP (Tier 1 `make test`; coverage disabled in thresholds) | `ci_verify_coverage`                                 |

The sealed hook generator rejects inline interpreter entries, so the platform
dispatch of the two pre-push hooks lives in the Makefile: `ci-check-push` runs
`make hook-check-push` and `verify-coverage` runs `make hook-verify-coverage`.

---

## 13. `GUARD_NONINTERACTIVE` Patch

In `scripts/lib/guard-install.sh`, the install prompt:

```bash
if [[ -t 0 ]] && [[ "${GUARD_NONINTERACTIVE:-0}" != "1" ]]; then
    # read -r response ...
fi
```

When `GUARD_NONINTERACTIVE=1`, installation proceeds without prompting.

---

## 14. Environment Variables

| Variable                     | Default                             | Effect                             |
| ---------------------------- | ----------------------------------- | ---------------------------------- |
| `WORKSPACE_GUARD_TEST_IMAGE` | `workspace-guard-test:ubuntu-22.04` | Image tag                          |
| `TEST_PODMAN_QUICK`          | `0`                                 | `1` skips Tier 3                   |
| `GUARD_NONINTERACTIVE`       | unset                               | `1` skips install prompt           |

---

## 15. Failure Modes

| Symptom                          | Likely cause                | Fix                                       |
| -------------------------------- | --------------------------- | ----------------------------------------- |
| `podman: command not found`      | Podman not bootstrapped     | `make init`                               |
| `podman machine` errors (Darwin) | VM not running              | `podman machine start`                    |
| Tier 3 `setcap` failure          | Container not privileged    | Ensure `run-tier3.sh` uses `--privileged` |
| `scripts/install-git-guard` missing | Guard checkout not mounted | Mount `${PROJECTS_ROOT}` at `/projects`  |
