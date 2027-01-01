# WORKSPACE-GUARD

WORKSPACE-GUARD wraps the most abusable surfaces of an agent dev machine in
compiled Rust guards, vetting every git invocation for destructive history
and policy bypass while containing GTFOBins-class SUID and file-capability
binaries behind per-binary policy wrappers.

It then root-locks `.git/` trees
and fleet identity files so agents cannot tamper with enforcement, and keeps
a continuous record of the result through GTFOBins baselines, drift checks,
and auditd/AIDE rules.

It is organized into five deployed programs:

1. **Program I - Git Guard.** Replaces `/usr/bin/git` and execs the real
   binary (`/usr/bin/git.original`, root-only, mode `0700`) only after
   argument, configuration-key, and environment checks pass. It root-locks
   `.git/`, enforces forward-only history, and delegates hook-based quality
   checks to WORKSPACE-CI.
2. **Program II-A - Binary Lock.** Contains GTFOBins-class SUID and
   file-capability binaries behind per-binary policy wrappers
   (`workspace-binary-guard` at each contained path, exec of `<path>.real`).
3. **Program II-C/D - Audit and Inventory.** Maintains live baselines against
   GTFOBins and konstruktoid catalogs, runs drift checks against them, and
   deploys auditd and AIDE rules.
4. **Program III - Home Lock.** Root-locks `~/.gitconfig`, `~/.ssh/*`, and
   declared config globs inside fleet accounts.
5. **Shell Guard.** Replaces `/bin/bash` with `workspace-shell-guard`,
   which scans every `-c` string and every untrusted script body against a
   regex pattern table (destructive commands, output suppression,
   exit swallows), executes untrusted scripts from a sealed memfd,
   and executes trusted scripts by path after provenance validation. Root and
   non-root automation use the same guarded `/bin/bash`; the sealed backing
   interpreter is not an automation interface.

Program II-B - Sandbox is roadmap: a hardened systemd unit template ships,
but the launcher binary that would apply Landlock, seccomp, and namespace
isolation is not yet built.

Enforcement rests on three ideas:

1. **Forward-only history.** Agents cannot rewrite, revert, restore, clean,
   stash, force-push, or bypass hooks (`--no-verify`); `stash` and `git
   commit --amend` are available only to operators via sudo, and destructive
   checkout/switch forms stay blocked even for root.
2. **Scoped root-locking.** Program I root-locks `.git/` inside workspace
   repos and provisioned-host clones; Program III root-locks user-global
   identity files and declared config globs. Locks are not applied to
   temporary sandboxes outside these scopes.
3. **Operator intent.** Root-owned policy YAMLs are edited through the
   sudo-gated `workspace-yaml-edit` binary, including field unset, literal
   comment cleanup, and digest-guarded file deletion. It manipulates source
   YAML directly while files stay root-owned; `/opt` mutations are forbidden.

Blocks are audited only to root-owned per-UID files under
`/var/lib/workspace-guard/audit/` and reported on `/dev/tty`. Full policy
detail is in `docs/specifications/`; operator workflow in
[docs/OPERATOR.md](docs/OPERATOR.md).

---

## What this repo covers

| Surface                           | Program                | Status                                             | Install                                     |
| --------------------------------- | ---------------------- | -------------------------------------------------- | ------------------------------------------- |
| Git wrapper                       | **I - Git Guard**      | Deployed                                           | `sudo make deploy-guard`                    |
| SUID and file-cap binaries        | **II-A - Binary lock** | Deployed                                           | `sudo make deploy-guard INSTALL_LOCK=true`  |
| Long-running agents under systemd | **II-B - Sandbox**     | Roadmap: unit template shipped, launcher not built | `make install-sandbox` (unit only)          |
| Audit and inventory               | **II-C + II-D**        | Deployed                                           | `make install-auditd`, `make sync-gtfobins` |
| Home-directory identity files     | **III - Home lock**    | Deployed                                           | `make install-home-lock`                    |
| `/bin/bash` command scanning      | **Shell guard**        | Deployed                                           | `sudo make deploy-guard`                    |

Programs compose on one host. Each has its own spec and operational
lifecycle. Programs I, II-A and the shell guard share one release install:
`sudo make deploy-guard` (sealed, tested release of origin/main;
[docs/OPERATOR.md](docs/OPERATOR.md)).

---

## Execution classes

| Class             | Mechanism                                           | Use                                                                                               |
| ----------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `host-exec`       | File capabilities on `/usr/bin/git` via `setcap`    | **Primary.** Agent dev hosts; IDE terminals do not run PAM login, so ambient caps are unavailable |
| `sandbox-service` | systemd `AmbientCapabilities` on `workspace-agent@` | Program II-B runtime only; installed by `make install-sandbox`, never by git install              |
| `root-only`       | `BUILD_MODE=root-only` in the harness               | CI soft barrier (Podman Tier 2 / PRoot / macOS); no host git guard                                |

The installed class is recorded at `/usr/lib/workspace-guard/deployment-class`,
which is the source of truth for drift, check, and runtime. The install does
not depend on the machine's hostname. See
[SPEC-GIT-GUARD-DEPLOYMENT](docs/specifications/SPEC-GIT-GUARD-DEPLOYMENT.md).

---

## Architecture

```mermaid
flowchart TB
  subgraph host [Framework dev host]
    P1[Program I - Git Guard]
    P2A[Program II-A - Binary lock]
    P2B[Program II-B - Sandbox]
    P3[Program III - Home lock]
  end

  P1 --> S1["/usr/bin/git"]
  S1 --> E1["workspace-guard → git.original"]
  P1 --> C1["workspace-yaml-edit operator intents"]
  P1 --> C2["ci_integrity: deployed CI content check"]

  P2A --> S2["GTFOBins SUID/CAP paths"]
  S2 --> E2["workspace-binary-guard → path.real"]

  SH[Shell guard] --> S5["/bin/bash (dpkg-divert)"]
  S5 --> E5["workspace-shell-guard → sealed/bash (0700, +i)"]

  P2B --> S3["workspace-agent@.service"]
  S3 --> E3["unit template; launcher roadmap"]

  P3 --> S4["~/.gitconfig · ~/.ssh/*"]
  S4 --> E4["root-owned identity files"]

  subgraph ops [Program II - Operations]
    P2C[II-C Audit]
    P2D[II-D Inventory]
  end

  P2C --> D1["auditd · AIDE · drift-check"]
  P2D --> D2["sync-gtfobins → res/*-baseline.yaml"]
```

---

## Security properties

Invariants enforced by the current code:

- Privilege delivery via SUID/file-cap exec; the guard refuses to run without
  a secure exec context (`AT_SECURE`), exit code 3.
- Deny-list policy engine. Exit codes: `0` success, `1` policy block,
  `2` infrastructure, `4` contract failure.
- Closed child environment: fixed allow-list of variables and hardcoded
  `PATH`.
- Config-key glob deny list on `-c` / `--config` / `--config-env`
  (`config/git_guard_policy_matrix.yaml`).
- `RLIMIT_NOFILE` clamp on guard children (65536, from
  `config/git_guard_resource_limits.yaml`).
- `git fetch` refspecs restricted to ref names; arbitrary URL refspecs are
  blocked.
- Upstream updates on protected branches are limited to fast-forward or rebase:
  `git pull --ff-only` and `git pull --rebase` (the rebase Git forks for the
  pull is authorized internally, REQ-GGUARD-064). Plain `git pull`/`git merge`
  and direct `git rebase` are blocked (see `AGENTS.md`).
- `.git/` ownership lock scoped to workspace repos and clones whose remotes
  point at provisioned hosts; everything else is untouched.
- Operator-registered exempt projects are honored only from a root-owned,
  immutable, parent-chain-verified registry at
  `/etc/workspace-guard/exempt-projects.yaml`; an exemption lifts only the CI
  hook/contract layer, is evaluated before the `vendored` anti-bypass, and every
  honored exemption is audited as `event=exempt`.
- Workspace detection fails closed: incomplete workspace markers or a
  workspace clone outside the workspace tree block enforcement bypass.
- CI deployment integrity at `/opt/workspace-ci` is verified by content as well
  as ownership (`git-guard/src/ci_integrity.rs`).
- Provisioned SSH key material is kept off agent-readable disk and offered
  through the guard-managed ssh wrapper (`config/git_ssh_allowlist.yaml`).

Shell-guard invariants:

- Every non-root `-c` string and every untrusted script body is scanned against
  a compiled-in regex pattern table; blocks exit 1, oversize/null-byte exit 2.
- Untrusted scripts execute the exact scanned bytes via a sealed memfd
  (`MFD_ALLOW_SEALING|MFD_EXEC`, `F_ADD_SEALS` full set), closing the
  scan-then-exec TOCTOU race.
- Trusted tier (a direct regular script owned by root under an
  immutable-anchored path) is executed by path without raw-text policy
  scanning; its provenance is the trust decision.
- Root and non-root automation use guarded `/bin/bash`. The `AT_SECURE` gate
  fails closed for non-root execution outside the installed capability context.
- Stock bash is sealed as `/usr/lib/workspace-guard/sealed/bash` (0700
  root:root, `chattr +i`) behind a `dpkg-divert`; blocks are appended to the
  invoking user's root-owned per-UID audit files with complete reversibly
  encoded evidence; inline credentials are prohibited and sanctioned
  secret-store paths are required.

---

## Program I - Git Guard

Replaces `/usr/bin/git` with a Rust guard that enforces repository policy
before delegating to `git.original`.

**Policy scope:**

- Subcommand blocks: `reset`, `clean`, `rebase`, `gc`, and related destructive
  operations; sudo-gated `checkout` / `switch` / `restore` / `submodule` /
  `stash`; flag gates on `--hard`, `--no-verify`, force push, protected-branch
  pull/merge; `--amend` sudo-gated. Every allowed root `sudo_gated` operation
  is recorded as an `event=allow` audit record before real Git runs
  (REQ-GGUARD-021a).
- Config-key glob deny list on `-c` / `--config` / `--config-env`.
- Closed child environment; capability flow keeps policy sub-calls
  least-privilege (no ambient caps) while the final exec path raises only
  `CAP_DAC_OVERRIDE`.
- Per-repo `.git/` ownership lock in host-exec mode, scoped as described in
  [Security properties](#security-properties).
- WORKSPACE-CI quality contract on commit and push.

**Config lock and CI integrity:**

- `workspace-yaml-edit` gives operators sudo-gated add/remove/set/unset,
  exact-comment removal, and digest-guarded deletion over root-owned policy
  YAMLs (`*_exceptions.yaml`, thresholds, excludes, gate configs), plus
  read-only get/list/validate operations. The guard's glob lock is
  unconditional; edits happen as root via atomic, fail-closed transforms.
  Mutations preserve owner/group/mode and are forbidden below `/opt`; deployed
  artifacts are replaced only through their release control plane (see
  SPEC-YAML-EDIT).
- `ci_integrity` verifies that `/opt/workspace-ci` content matches
  the expected tree, so an agent-modified deployment is detected even when
  file ownership still looks correct.

| Document                                                                      | Content                                    |
| ----------------------------------------------------------------------------- | ------------------------------------------ |
| [SPEC-GIT-GUARD](docs/specifications/SPEC-GIT-GUARD.md)                       | Policy engine, rules, config keys          |
| [SPEC-GIT-GUARD-DEPLOYMENT](docs/specifications/SPEC-GIT-GUARD-DEPLOYMENT.md) | Install classes, host profiles, drift      |
| [SPEC-GIT-GUARD-HARDENING](docs/specifications/SPEC-GIT-GUARD-HARDENING.md)   | `.git` lock, capability flow, threat model |
| [SPEC-YAML-EDIT](docs/specifications/SPEC-YAML-EDIT.md)                       | Sudo-gated YAML policy editor              |

---

## Program II - System surface

### II-A Binary lock

`workspace-binary-guard` is built once and installed at each contained path.
At runtime it resolves policy from `basename(argv[0])`, validates arguments
and environment, and either blocks or `execve()`s `<path>.real`. Policies are
compile-time baked from `config/binary_guard_policy_rules.yaml` and
`res/binary-lock.yaml` (generated by sync).

Typical dispositions: `deny-non-root`, `deny-all-non-root`, `arg-validate`
(for example `sudo`, `passwd`), `pass-through` for vetted helpers.

### II-B Sandbox (roadmap)

`config/systemd/workspace-agent@.service` ships the hardened unit template
(capability bounding set, `NoNewPrivileges`, seccomp filter, address-family
restriction, `PrivateDevices`, resource limits), and `make install-sandbox`
installs it. The unit's `ExecStart` launcher
(`/usr/local/bin/workspace-sandbox-launcher`) is not built yet, so the unit
cannot be started. Do not run `install-sandbox` on IDE-shell hosts.

### II-C Audit and II-D Inventory

- `make sync-gtfobins`: fetch GTFOBins and konstruktoid, match live SUID/CAP
  surface, emit `res/suid-baseline.yaml`, `res/fcap-baseline.yaml`,
  `res/binary-lock.yaml`, `res/cve-catalog.yaml`.
- `make drift-check`: compare live host to committed baselines; exit non-zero
  on CRITICAL drift.
- `make install-auditd`: deploy `config/auditd/99-workspace-guard.rules` and
  AIDE configuration.

| Document                                                      | Content                         |
| ------------------------------------------------------------- | ------------------------------- |
| [SPEC-EXEC-POLICY](docs/specifications/SPEC-EXEC-POLICY.md)   | Always-on exclusive execution posture and rule disposition |
| [SPEC-BINARY-LOCK](docs/specifications/SPEC-BINARY-LOCK.md)   | Contain-via-guard procedure     |
| [SPEC-SANDBOX](docs/specifications/SPEC-SANDBOX.md)           | Profiles and systemd unit       |
| [SPEC-AUDIT](docs/specifications/SPEC-AUDIT.md)               | auditd and integrity monitoring |
| [SPEC-CAP-THROTTLE](docs/specifications/SPEC-CAP-THROTTLE.md) | Capability allowlists           |
| [RESEARCH-SYSTEM-BINARIES](docs/RESEARCH-SYSTEM-BINARIES.md)  | CVE catalog and layer rationale |

---

## Program III - Home directory lock

Locks user-global git and SSH identity files by transferring ownership to
root. Agents cannot open `~/.gitconfig` or `~/.ssh/authorized_keys` for write;
per-repo `.git/config` is already covered by Program I. Paths and modes are
defined in `config/shared_locked_paths.yaml`, which declares four categories:
recursive tree paths, recursive tree globs, individual files, and filename
globs.

```bash
sudo make install-home-lock
make home-drift-check
```

| Document                                                | Content                   |
| ------------------------------------------------------- | ------------------------- |
| [SPEC-HOME-LOCK](docs/specifications/SPEC-HOME-LOCK.md) | Install, uninstall, drift |
| [REQ-HOME-LOCK](docs/requirements/REQ-HOME-LOCK.md)     | Requirements (`REQ-HL-*`) |

---

## Host install

**Recommended** on agent dev hosts: one-shot stack (admin break-glass, fleet
user hardening, git/SSH identity, guard programs). See
[SPEC-HOST-PROVISION](docs/specifications/SPEC-HOST-PROVISION.md).

```bash
cp config/host-provision.yaml.example config/host-provision.yaml
cp config/home-lock-users.yaml.example config/home-lock-users.yaml
# edit locally; live files are gitignored

sudo make guard-up             # idempotent fleet bring-up (from workspace root)
# Or with a chosen admin password:
#   export WORKSPACE_ADMIN_PASSWORD='...' && sudo -E make guard-up
# Preflight (read-only): sudo make provision-host-preflight
make guard-check
sudo make install-hooks        # root: .git/hooks is root-owned in host-exec
```

For a guard code change, push it to origin/main, fast-forward the checkout,
then deploy the release (build, tests, seal, install, always reconciles):

```bash
git pull --ff-only
sudo make deploy-guard            # or REV=<ancestor commit> to roll back
```

If `make build-guard` was run as root, `target/` is left root-owned and later
agent runs of cargo fail; hand it back with
`sudo chown -R "$(id -u):$(id -g)" target/`.

Phase 1 of provisioning prints a one-time **admin** password; phase 2 prompts
for it before phase 3 fleet account setup. Fleet **sudo is never modified**.
Mandatory audit: **RED CRITICAL** if a provisioned fleet user exists and has
sudo (group, sudoers, or `sudo -l`); **YELLOW WARN** if the user exists
without sudo. Unmanaged direct-root sudoers grants block phase 3 until removed
or acknowledged.

### Operator commands

Run from the workspace root; full detail in
[docs/OPERATOR.md](docs/OPERATOR.md).

| Command                                                 | Purpose                                                                   |
| ------------------------------------------------------- | ------------------------------------------------------------------------- |
| `sudo make guard-up`                                    | Idempotent bring-up (provision plus git guard plus shell guard as needed) |
| `sudo make guard-refresh`                               | Redeploy via `deploy-guard` after pulling (alias `refresh-guard`)         |
| `make guard-check`                                      | Read-only health check (git guard plus shell guard)                       |
| `sudo make guard-down`                                  | Remove shell guard and git guard (provision state preserved)              |
| `sudo make deploy-guard [REV=..] [INSTALL_LOCK=true]`   | Build, test, seal + install the whole guard stack (REQ-SHG-610)           |
| `sudo make install-exempt-registry`                     | Provision/re-verify the root-owned CI-contract exemption registry (SPEC-GIT-GUARD §6.5) |
| `sudo make yaml-add FILE=.. KEY=.. FIELDS=".."`         | Append a YAML policy entry                                                |
| `sudo make yaml-add-block FILE=.. KEY=.. BLOCK=..`       | Append a list item from raw YAML (nested collections)                     |
| `sudo make yaml-remove FILE=.. KEY=.. FIELDS=".."`      | Remove matching YAML policy entries                                       |
| `sudo make yaml-set FILE=.. KEY=.. VALUE=..`            | Set a YAML policy scalar                                                  |
| `sudo make yaml-set-item FILE=.. KEY=.. MATCH=.. FIELD=.. VALUE=..` | Change one field of one list item in place                    |
| `sudo make yaml-unset FILE=.. KEY='hooks[].safety'`      | Remove a field through a dotted mapping/list-wildcard path                 |
| `sudo make yaml-remove-comment FILE=.. VALUE=".."`      | Remove every exact matching full YAML comment line                        |
| `sudo make yaml-delete FILE=.. EXPECT_SHA256=..`         | Delete one policy file only when its reviewed SHA-256 still matches       |
| `make yaml-list FILE=..` / `make yaml-validate FILE=..` | Print / schema-validate a YAML policy file                                |

---

## Repository layout

Two Rust packages. The privileged Git guard is a standalone package with its own
lockfile and no path dependency on the rest of the repo, so dependencies needed
by the other tools cannot enter its closure. The top-level package builds the
four non-privileged binaries, each with its submodules grouped under a directory
named for its bin root so no module exceeds the structural limits in
`config/file_length_limits.yaml`.

```text
git-guard/                 # standalone privileged package (own Cargo.lock)
├── build.rs
├── .cargo/config.toml
├── src/                   # main.rs, linux_ffi.rs, args/block/sanitize,
│                          #   exec/gitdir/sealed_repo/reconcile, remote/fetch,
│                          #   vendored, agent_identity/ci_integrity, ...
└── tests/integration_test.rs

src/                       # non-privileged package
├── shell_guard/           # main.rs (bin root) + fd.rs, report.rs, tests.rs
├── binary_guard/          # main.rs (bin root) + policy_types.rs, tests.rs
├── yaml_edit/             # main.rs (bin root) + engine, schema, splice, ...
└── git_ssh.rs
```

`git-guard/src/linux_ffi.rs` is the sole reviewed `unsafe` boundary; see
[SPEC-GIT-GUARD-IMPL](docs/specifications/SPEC-GIT-GUARD-IMPL.md) section 8.3.

## Building and testing

Crate and harness development for WORKSPACE-GUARD itself (not guard install on
dev hosts; see [Host install](#host-install)).

```bash
make check-push        # fmt, clippy, check, cargo test, host-provision Podman E2E
make test-shell        # bats suite (scripts and helpers)
make test-podman-provision # host-provision E2E only (also in check-push on Linux)
make test-podman-quick # Podman tiers 0-2
make test-podman       # + Tier 3 host-exec E2E
```

```bash
make build-guard
BUILD_MODE=root-only make build-guard
make lint
make sync-gtfobins-linux   # Regenerate baselines inside Linux container
```

macOS hosts use `make init` and the Podman harness for Linux-kernel tests.
See [SPEC-PODMAN-TESTING](docs/specifications/SPEC-PODMAN-TESTING.md).

---

## Requirements and specifications

| Area           | Requirements                                                  | Specifications                                                                                                                                                                                            |
| -------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Git guard      | [REQ-GIT-GUARD](docs/requirements/REQ-GIT-GUARD.md)           | [SPEC-GIT-GUARD](docs/specifications/SPEC-GIT-GUARD.md), [SPEC-GIT-GUARD-IMPL](docs/specifications/SPEC-GIT-GUARD-IMPL.md), [SPEC-GIT-GUARD-DEPLOYMENT](docs/specifications/SPEC-GIT-GUARD-DEPLOYMENT.md) |
| System surface | [REQ-SANDBOX](docs/requirements/REQ-SANDBOX.md)               | [SPEC-BINARY-LOCK](docs/specifications/SPEC-BINARY-LOCK.md), [SPEC-SANDBOX](docs/specifications/SPEC-SANDBOX.md), [SPEC-AUDIT](docs/specifications/SPEC-AUDIT.md)                                         |
| Home lock      | [REQ-HOME-LOCK](docs/requirements/REQ-HOME-LOCK.md)           | [SPEC-HOME-LOCK](docs/specifications/SPEC-HOME-LOCK.md)                                                                                                                                                   |
| Shell guard    | [REQ-SHELL-GUARD](docs/requirements/REQ-SHELL-GUARD.md)       | [SPEC-SHELL-GUARD](docs/specifications/SPEC-SHELL-GUARD.md)                                                                                                                                               |
| Host provision | n/a                                                           | [SPEC-HOST-PROVISION](docs/specifications/SPEC-HOST-PROVISION.md)                                                                                                                                         |
| Podman testing | [REQ-PODMAN-TESTING](docs/requirements/REQ-PODMAN-TESTING.md) | [SPEC-PODMAN-TESTING](docs/specifications/SPEC-PODMAN-TESTING.md)                                                                                                                                         |

Canonical reference sources: [docs/references/SOURCES.md](docs/references/SOURCES.md).

---

## License

Internal. Independent AI Labs.
